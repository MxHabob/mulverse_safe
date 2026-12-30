import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as Crypto from "expo-crypto";
import { useState } from "react";
import { useToast } from "@/components/ui/toast";
import { useAuth } from "@/lib/api";
import {
  legacyApi,
  type HeirGrantSummaryResponse,
  type LegacyMode,
  type LegacyPlanResponse,
} from "@/lib/api/legacy";
import { useI18n } from "@/lib/i18n";
import {
  combineShareCodes,
  splitSecret,
  unwrapLegacyPayload,
  wrapLegacyPayload,
} from "@/lib/vault/legacy-crypto";
import {
  authenticateVault,
  listCredentials,
  listTotpAccounts,
  listVaultNotes,
} from "@/lib/vault/vault-store";

export const LEGACY_QUERY_KEYS = {
  plan: ["vault", "legacy", "plan"] as const,
  grants: ["vault", "legacy", "grants"] as const,
};

export interface GeneratedLegacyBundle {
  mode: LegacyMode;
  shareA: string;
  shareB: string;
  shareC: string;
  shareCommitments: [string, string, string];
  wrappedVmk: string;
  wrappedVmkNonce: string;
}

export interface ClaimedLegacyPayload {
  planId: string;
  wrappedVmk: string;
  wrappedVmkNonce: string;
}

export function useDigitalLegacy() {
  const { t } = useI18n();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { isAuthenticated } = useAuth();

  const [mode, setMode] = useState<LegacyMode>("single_paper");
  const [heirName, setHeirName] = useState("");
  const [heirEmail, setHeirEmail] = useState("");
  const [coHeirName, setCoHeirName] = useState("");
  const [coHeirEmail, setCoHeirEmail] = useState("");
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

      const snapshotJson = JSON.stringify({
        exportedAt: new Date().toISOString(),
        credentials,
        notes,
        totp,
      });

      const legacyKey = Crypto.getRandomBytes(32);
      const wrapped = await wrapLegacyPayload(snapshotJson, legacyKey);
      const shares = await splitSecret(legacyKey, 3, 2);
      const shareA = shares[0]?.code ?? "";
      const shareB = shares[1]?.code ?? "";
      const shareC = shares[2]?.code ?? "";
      const shareCommitments: [string, string, string] = [
        shares[0]?.commitmentHex ?? "",
        shares[1]?.commitmentHex ?? "",
        shares[2]?.commitmentHex ?? "",
      ];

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

      await legacyApi.setupPlan({
        mode,
        wrapped_vmk: wrapped.ciphertext,
        wrapped_vmk_nonce: wrapped.nonce,
        share_c_ciphertext: null,
        silence_days: silenceDays,
        grace_hours: 72,
        heirs,
      });

      setGeneratedBundle({
        mode,
        shareA,
        shareB,
        shareC,
        shareCommitments,
        wrappedVmk: wrapped.ciphertext,
        wrappedVmkNonce: wrapped.nonce,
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
      if (
        res.status === "approved" &&
        res.wrapped_vmk &&
        res.wrapped_vmk_nonce
      ) {
        setClaimedPayload({
          planId: res.plan_id,
          wrappedVmk: res.wrapped_vmk,
          wrappedVmkNonce: res.wrapped_vmk_nonce,
        });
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
      if (
        res.status === "approved" &&
        res.wrapped_vmk &&
        res.wrapped_vmk_nonce
      ) {
        setClaimedPayload({
          planId: res.plan_id,
          wrappedVmk: res.wrapped_vmk,
          wrappedVmkNonce: res.wrapped_vmk_nonce,
        });
      }
      return res;
    },
    onSuccess: (res) => {
      if (res.status === "approved") {
        toast.success(t("safe_legacy_unlock_ready"));
      } else {
        toast.info(t("safe_legacy_unlock_pending"));
      }
    },
    onError: (err) => {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    },
  });

  const combineOffline = async (wrappedVmk: string, nonce: string) => {
    try {
      const key = await combineShareCodes([shareInputOne, shareInputTwo]);
      const json = await unwrapLegacyPayload(wrappedVmk, nonce, key);
      setUnlockedExportJson(json);
      toast.success(t("safe_legacy_unlock_ready"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    }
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
    shareInputOne,
    setShareInputOne,
    shareInputTwo,
    setShareInputTwo,
    unlockedExportJson,
    combineOffline,
  };
}
