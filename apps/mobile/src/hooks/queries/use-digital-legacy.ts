import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as Crypto from "expo-crypto";
import { useState } from "react";
import { useToast } from "@/components/ui/toast";
import { useAuth } from "@/lib/api";
import {
  legacyApi,
  type HeirGrantSummaryResponse,
  type LegacyClaimResponse,
  type LegacyMode,
  type LegacyPlanResponse,
} from "@/lib/api/legacy";
import { useI18n } from "@/lib/i18n";
import {
  combineShareCodes,
  splitSecret,
  unwrapLegacyPayload,
  verifyLegacyShareCommitments,
  wrapLegacyPayload,
} from "@/lib/vault/legacy-crypto";
import {
  DOMAIN_LEGACY_MANIFEST,
  type LegacyPolicyManifestWire,
  buildLegacyManifestCanonicalBytes,
  buildLegacyShareKemAad,
  buildLegacySnapshotAad,
  bytesToHex,
  computeMqk1RecipientId,
  hexToBytes,
  openLegacyShareFromHeirKem,
  sealLegacyShareForHeirKem,
  signMqg1Hex,
  verifyLegacyManifest,
} from "@/lib/vault/vault-crypto";
import { syncVaultSnapshot } from "@/lib/vault/vault-sync";
import {
  authenticateVault,
  getOrCreateDerivedVaultKeys,
  listCredentials,
  listTotpAccounts,
  listVaultNotes,
} from "@/lib/vault/vault-store";

export const LEGACY_QUERY_KEYS = {
  plan: ["vault", "legacy", "plan"] as const,
  grants: ["vault", "legacy", "grants"] as const,
};

export interface LegacyRecoveryBundle {
  planId: string;
  policyVersion: number;
  orgId: string;
  ownerUserId: string;
  wrappedVmk: string;
  wrappedVmkNonce: string;
  manifest: LegacyPolicyManifestWire;
  manifestMqg1: string;
  ownerIdentityMqv1Hex: string;
}

export interface GeneratedLegacyBundle extends LegacyRecoveryBundle {
  mode: LegacyMode;
  shareA: string;
  shareB: string;
  shareC: string;
  shareCommitments: [string, string, string];
  sealedShareCEnvelopeHex: string | null;
}

export type ClaimedLegacyPayload = LegacyRecoveryBundle;

const LEGACY_GRACE_HOURS = 72;

function canonicalEqual(
  a: LegacyPolicyManifestWire,
  b: LegacyPolicyManifestWire,
): boolean {
  return (
    bytesToHex(buildLegacyManifestCanonicalBytes(a)) ===
    bytesToHex(buildLegacyManifestCanonicalBytes(b))
  );
}

async function decodeClaimedPackage(
  res: LegacyClaimResponse,
  expectedPlanId: string,
): Promise<ClaimedLegacyPayload | null> {
  if (res.status !== "approved") return null;
  if (res.plan_id !== expectedPlanId) {
    throw new Error("Legacy claim response plan_id mismatch");
  }
  if (!res.wrapped_vmk || !res.wrapped_vmk_nonce) {
    throw new Error("Approved legacy package is missing wrapped vault key");
  }
  if (
    !res.manifest_json ||
    !res.manifest_mqg1 ||
    !res.owner_identity_mqv1_hex
  ) {
    throw new Error(
      "Approved legacy package is missing the signed manifest or owner identity key",
    );
  }
  const manifest = await verifyLegacyManifest({
    manifestJson: res.manifest_json,
    signatureHex: res.manifest_mqg1,
    ownerIdentityMqv1Hex: res.owner_identity_mqv1_hex,
    expectedPlanId: res.plan_id,
  });
  return {
    planId: res.plan_id,
    policyVersion: manifest.policy_version,
    orgId: manifest.org_id,
    ownerUserId: manifest.owner_user_id,
    wrappedVmk: res.wrapped_vmk,
    wrappedVmkNonce: res.wrapped_vmk_nonce,
    manifest,
    manifestMqg1: res.manifest_mqg1,
    ownerIdentityMqv1Hex: res.owner_identity_mqv1_hex,
  };
}

export function useDigitalLegacy() {
  const { t } = useI18n();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { isAuthenticated, userId, orgId } = useAuth();

  const [mode, setMode] = useState<LegacyMode>("single_paper");
  const [heirName, setHeirName] = useState("");
  const [heirEmail, setHeirEmail] = useState("");
  const [coHeirName, setCoHeirName] = useState("");
  const [coHeirEmail, setCoHeirEmail] = useState("");
  const [heirKemPublicHex, setHeirKemPublicHex] = useState("");
  const [coHeirKemPublicHex, setCoHeirKemPublicHex] = useState("");
  const [silenceDays, setSilenceDays] = useState(60);
  const [generatedBundle, setGeneratedBundle] =
    useState<GeneratedLegacyBundle | null>(null);
  const [claimedPayload, setClaimedPayload] =
    useState<ClaimedLegacyPayload | null>(null);

  const [shareInputOne, setShareInputOne] = useState("");
  const [shareInputTwo, setShareInputTwo] = useState("");
  const [unlockedExportJson, setUnlockedExportJson] = useState<string | null>(
    null,
  );

  const planQuery = useQuery<LegacyPlanResponse | null>({
    queryKey: LEGACY_QUERY_KEYS.plan,
    queryFn: async () => {
      const res = await legacyApi.getPlan();
      return res.plan;
    },
    enabled: isAuthenticated,
    staleTime: 1000 * 60,
  });

  const grantsQuery = useQuery<HeirGrantSummaryResponse[]>({
    queryKey: LEGACY_QUERY_KEYS.grants,
    queryFn: async () => {
      const res = await legacyApi.listGrants();
      return res.grants;
    },
    enabled: isAuthenticated,
    staleTime: 1000 * 60,
  });

  const setupMutation = useMutation({
    mutationFn: async () => {
      if (!isAuthenticated) {
        throw new Error(t("safe_auth_sign_in_title"));
      }
      if (!userId || !orgId) {
        throw new Error(t("safe_auth_sign_in_title"));
      }
      if (!heirName.trim() || !heirEmail.trim()) {
        throw new Error(t("safe_legacy_missing_heir"));
      }
      if (mode === "dual_heir" && (!coHeirName.trim() || !coHeirEmail.trim())) {
        throw new Error(t("safe_legacy_missing_co_heir"));
      }

      const ok = await authenticateVault(t("safe_vault_unlock_prompt"));
      if (!ok) {
        throw new Error(t("safe_vault_unlock_prompt"));
      }

      const [credentials, notes, totp] = await Promise.all([
        listCredentials(),
        listVaultNotes(),
        listTotpAccounts(),
      ]);

      const legacyKey = Crypto.getRandomBytes(32);
      const shares = await splitSecret(legacyKey, 3, 2);
      const byIndex = new Map(shares.map((share) => [share.index, share]));
      const shareOne = byIndex.get(1);
      const shareTwo = byIndex.get(2);
      const shareThree = byIndex.get(3);
      if (!shareOne || !shareTwo || !shareThree) {
        throw new Error("Failed to generate 2-of-3 recovery shares");
      }
      const shareCommitments: [string, string, string] = [
        shareOne.commitmentHex,
        shareTwo.commitmentHex,
        shareThree.commitmentHex,
      ];

      // Ensure the owner vault head/identity is pinned on the server first;
      // setup with a signed manifest rejects an unpinned vault identity.
      await syncVaultSnapshot({ userId, orgId });
      const { derived } = await getOrCreateDerivedVaultKeys();
      const ownerIdentityHex = bytesToHex(derived.identityVerificationBlob);

      const latestPlan = await legacyApi.getPlan();
      const policyVersion = (latestPlan.plan?.key_version ?? 0) + 1;
      const planId = Crypto.randomUUID();
      const clampedSilence = Math.min(365, Math.max(7, silenceDays));

      const primaryMqk1Hex = heirKemPublicHex.trim();
      const coMqk1Hex = coHeirKemPublicHex.trim();
      if (mode === "heir_kem_2of3" && !primaryMqk1Hex) {
        throw new Error(
          "Heir MQK1 public key is required for heir_kem_2of3 mode",
        );
      }

      const heirRids: number[][] = [];
      if (primaryMqk1Hex) {
        const rid = await computeMqk1RecipientId(hexToBytes(primaryMqk1Hex));
        heirRids.push(Array.from(rid));
      }
      if (coMqk1Hex) {
        const rid = await computeMqk1RecipientId(hexToBytes(coMqk1Hex));
        heirRids.push(Array.from(rid));
      }

      let sealedShareCEnvelopeHex: string | null = null;
      if (mode === "heir_kem_2of3" || primaryMqk1Hex) {
        const shareAad = buildLegacyShareKemAad({
          orgId,
          ownerUserId: userId,
          planId,
          policyVersion,
          shareIndex: 3,
        });
        const sealed = await sealLegacyShareForHeirKem({
          heirMqk1Hex: primaryMqk1Hex,
          shareMqh1Bytes: shareThree.mqh1Blob,
          aad: shareAad,
        });
        sealedShareCEnvelopeHex = sealed.envelopeHex;
      }

      const manifest: LegacyPolicyManifestWire = {
        plan_id: planId,
        org_id: orgId,
        owner_user_id: userId,
        threshold: 2,
        total_shares: 3,
        policy_version: policyVersion,
        silence_days: clampedSilence,
        grace_hours: LEGACY_GRACE_HOURS,
        revoked: false,
        share_commitments: shareCommitments.map((hex) =>
          Array.from(hexToBytes(hex)),
        ),
        heir_rids: heirRids,
      };
      const canonicalManifest = buildLegacyManifestCanonicalBytes(manifest);
      const manifestMqg1 = await signMqg1Hex({
        signingBlob: derived.identitySigningBlob,
        payload: canonicalManifest,
        domain: DOMAIN_LEGACY_MANIFEST,
        counter: policyVersion,
      });

      const snapshotJson = JSON.stringify({
        exportedAt: new Date().toISOString(),
        credentials,
        notes,
        totp,
      });
      const snapshotAad = buildLegacySnapshotAad({
        orgId,
        ownerUserId: userId,
        planId,
        policyVersion,
      });
      const wrapped = await wrapLegacyPayload(
        snapshotJson,
        legacyKey,
        snapshotAad,
      );

      const heirs = [
        {
          name: heirName.trim(),
          email: heirEmail.trim().toLowerCase(),
          share_index: 1,
          role: "primary" as const,
        },
        ...(mode === "dual_heir"
          ? [
              {
                name: coHeirName.trim(),
                email: coHeirEmail.trim().toLowerCase(),
                share_index: 2,
                role: "co_guardian" as const,
              },
            ]
          : []),
      ];

      const response = await legacyApi.setupPlan({
        mode,
        wrapped_vmk: wrapped.ciphertext,
        wrapped_vmk_nonce: wrapped.nonce,
        share_c_ciphertext: sealedShareCEnvelopeHex,
        silence_days: clampedSilence,
        grace_hours: LEGACY_GRACE_HOURS,
        heirs,
        manifest_json: JSON.stringify(manifest),
        manifest_mqg1: manifestMqg1,
      });
      if (
        response.id !== planId ||
        response.key_version !== policyVersion ||
        !response.manifest_json ||
        !response.manifest_mqg1
      ) {
        throw new Error("Server legacy plan does not match signed manifest");
      }
      const returnedManifest = await verifyLegacyManifest({
        manifestJson: response.manifest_json,
        signatureHex: response.manifest_mqg1,
        ownerIdentityMqv1Hex: ownerIdentityHex,
        expectedPlanId: planId,
        expectedOrgId: orgId,
        expectedOwnerUserId: userId,
      });
      if (!canonicalEqual(returnedManifest, manifest)) {
        throw new Error(
          "Server returned a different legacy manifest than signed",
        );
      }

      setGeneratedBundle({
        mode,
        planId,
        policyVersion,
        orgId,
        ownerUserId: userId,
        shareA: shareOne.code,
        shareB: shareTwo.code,
        shareC: shareThree.code,
        shareCommitments,
        sealedShareCEnvelopeHex,
        wrappedVmk: wrapped.ciphertext,
        wrappedVmkNonce: wrapped.nonce,
        manifest: returnedManifest,
        manifestMqg1: response.manifest_mqg1,
        ownerIdentityMqv1Hex: ownerIdentityHex,
      });
    },
    onSuccess: () => {
      toast.success(t("safe_legacy_saved"));
      void queryClient.invalidateQueries({ queryKey: LEGACY_QUERY_KEYS.plan });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (planId: string) => legacyApi.revokePlan(planId),
    onSuccess: () => {
      setGeneratedBundle(null);
      setClaimedPayload(null);
      setUnlockedExportJson(null);
      toast.success(t("safe_legacy_revoked"));
      void queryClient.invalidateQueries({ queryKey: LEGACY_QUERY_KEYS.plan });
    },
  });

  const rejectMutation = useMutation({
    mutationFn: (requestId: string) => legacyApi.rejectUnlock(requestId),
    onSuccess: () => {
      toast.success(t("safe_legacy_rejected"));
      void queryClient.invalidateQueries({ queryKey: LEGACY_QUERY_KEYS.plan });
    },
  });

  const requestUnlockMutation = useMutation({
    mutationFn: async (planId: string) => {
      const res = await legacyApi.requestUnlock(planId);
      const payload = await decodeClaimedPackage(res, planId);
      if (payload) {
        setClaimedPayload(payload);
      }
      return res;
    },
    onSuccess: (res) => {
      if (res.status === "approved") {
        toast.success(t("safe_legacy_unlock_ready"));
      } else {
        toast.info(t("safe_legacy_unlock_pending"));
      }
      void queryClient.invalidateQueries({
        queryKey: LEGACY_QUERY_KEYS.grants,
      });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    },
  });

  const claimShareMutation = useMutation({
    mutationFn: async (planId: string) => {
      const res = await legacyApi.claimShare(planId);
      const payload = await decodeClaimedPackage(res, planId);
      if (payload) {
        setClaimedPayload(payload);
      }
      return res;
    },
    onSuccess: (res) => {
      if (res.status === "approved") {
        toast.success(t("safe_legacy_unlock_ready"));
      } else {
        toast.info(t("safe_legacy_unlock_pending"));
      }
      void queryClient.invalidateQueries({
        queryKey: LEGACY_QUERY_KEYS.grants,
      });
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    },
  });

  const combineOffline = async (target: LegacyRecoveryBundle) => {
    try {
      const codes = [shareInputOne.trim(), shareInputTwo.trim()];
      if (codes.some((code) => !code)) {
        throw new Error("Enter two recovery shares");
      }
      if (target.manifest.revoked) {
        throw new Error("Legacy plan has been revoked");
      }
      // Re-verify the signed manifest at recovery time before trusting its
      // share commitments or decrypting the snapshot.
      const verifiedManifest = await verifyLegacyManifest({
        manifestJson: JSON.stringify(target.manifest),
        signatureHex: target.manifestMqg1,
        ownerIdentityMqv1Hex: target.ownerIdentityMqv1Hex,
        expectedPlanId: target.planId,
        expectedOrgId: target.orgId,
        expectedOwnerUserId: target.ownerUserId,
      });
      if (!canonicalEqual(verifiedManifest, target.manifest)) {
        throw new Error("Legacy manifest verification mismatch");
      }
      await verifyLegacyShareCommitments(
        codes,
        target.manifest.threshold,
        target.manifest.total_shares,
        target.manifest.share_commitments,
      );
      const key = await combineShareCodes(codes);
      const aad = buildLegacySnapshotAad({
        orgId: target.orgId,
        ownerUserId: target.ownerUserId,
        planId: target.planId,
        policyVersion: target.policyVersion,
      });
      const json = await unwrapLegacyPayload(
        target.wrappedVmk,
        target.wrappedVmkNonce,
        key,
        aad,
      );
      setUnlockedExportJson(json);
      toast.success(t("safe_legacy_unlock_ready"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    }
  };

  const decryptHeirKemShare = async (
    envelopeHex: string,
    shareIndex: number,
  ): Promise<Uint8Array> => {
    const target = claimedPayload;
    if (!target) {
      throw new Error("No claimed legacy package available");
    }
    const { derived } = await getOrCreateDerivedVaultKeys();
    const aad = buildLegacyShareKemAad({
      orgId: target.orgId,
      ownerUserId: target.ownerUserId,
      planId: target.planId,
      policyVersion: target.policyVersion,
      shareIndex,
    });
    return openLegacyShareFromHeirKem({
      secretMqd1Blob: derived.userKemSecretBlob,
      envelopeHex,
      aad,
    });
  };

  return {
    isAuthenticated,
    mode,
    setMode,
    heirName,
    setHeirName,
    heirEmail,
    setHeirEmail,
    coHeirName,
    setCoHeirName,
    coHeirEmail,
    setCoHeirEmail,
    heirKemPublicHex,
    setHeirKemPublicHex,
    coHeirKemPublicHex,
    setCoHeirKemPublicHex,
    silenceDays,
    setSilenceDays,
    generatedBundle,
    claimedPayload,
    plan: planQuery.data ?? null,
    isLoadingPlan: planQuery.isLoading,
    grants: grantsQuery.data ?? [],
    isSaving: setupMutation.isPending,
    createPlan: () => {
      if (!isAuthenticated) return;
      setupMutation.mutate();
    },
    revokePlan: (planId: string) => revokeMutation.mutate(planId),
    rejectRequest: (requestId: string) => rejectMutation.mutate(requestId),
    requestUnlock: (planId: string) => requestUnlockMutation.mutate(planId),
    claimApprovedPackage: (planId: string) => claimShareMutation.mutate(planId),
    decryptHeirKemShare,
    shareInputOne,
    setShareInputOne,
    shareInputTwo,
    setShareInputTwo,
    unlockedExportJson,
    combineOffline,
  };
}
