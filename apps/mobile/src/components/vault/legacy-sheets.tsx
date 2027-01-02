import * as Clipboard from "expo-clipboard";
import React, { useEffect, useState } from "react";
import { Share, View } from "react-native";
import QRCode from "react-native-qrcode-svg";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Drawer,
  DrawerContent,
  DrawerFooter,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import type { GeneratedLegacyBundle } from "@/hooks/queries/use-digital-legacy";
import { useI18n } from "@/lib/i18n";
import {
  combineShareCodes,
  unwrapLegacyPayload,
  verifyLegacyShareCommitments,
} from "@/lib/vault/legacy-crypto";
import {
  buildLegacySnapshotAad,
  verifyLegacyManifest,
} from "@/lib/vault/vault-crypto";

export function LegacyBundleSheet({
  visible,
  bundle,
  onClose,
}: {
  visible: boolean;
  bundle: GeneratedLegacyBundle | null;
  onClose: () => void;
}) {
  const { isArabic, t } = useI18n();
  const toast = useToast();
  const [dryRunRunning, setDryRunRunning] = useState(false);
  const [dryRunResult, setDryRunResult] = useState<
    | {
        ok: true;
        passwords: number;
        notes: number;
        totp: number;
      }
    | { ok: false; error: string }
    | null
  >(null);

  useEffect(() => {
    setDryRunResult(null);
  }, [bundle?.planId, visible]);

  async function runRecoveryDryRun() {
    if (!bundle) return;
    setDryRunRunning(true);
    setDryRunResult(null);
    try {
      const verified = await verifyLegacyManifest({
        manifestJson: JSON.stringify(bundle.manifest),
        signatureHex: bundle.manifestMqg1,
        ownerIdentityMqv1Hex: bundle.ownerIdentityMqv1Hex,
        expectedPlanId: bundle.planId,
        expectedOrgId: bundle.orgId,
        expectedOwnerUserId: bundle.ownerUserId,
      });
      const codes = [bundle.shareA, bundle.shareB];
      await verifyLegacyShareCommitments(
        codes,
        verified.threshold,
        verified.total_shares,
        verified.share_commitments,
      );
      const key = await combineShareCodes(codes);
      const aad = buildLegacySnapshotAad({
        orgId: bundle.orgId,
        ownerUserId: bundle.ownerUserId,
        planId: bundle.planId,
        policyVersion: bundle.policyVersion,
      });
      const json = await unwrapLegacyPayload(
        bundle.wrappedVmk,
        bundle.wrappedVmkNonce,
        key,
        aad,
      );
      const parsed = JSON.parse(json) as {
        credentials?: unknown[];
        notes?: unknown[];
        totp?: unknown[];
      };
      setDryRunResult({
        ok: true,
        passwords: Array.isArray(parsed.credentials)
          ? parsed.credentials.length
          : 0,
        notes: Array.isArray(parsed.notes) ? parsed.notes.length : 0,
        totp: Array.isArray(parsed.totp) ? parsed.totp.length : 0,
      });
      toast.success(
        isArabic
          ? "تم التحقق من سلامة الاستعادة محليًا بنجاح."
          : "Offline recovery dry-run verified successfully.",
      );
    } catch (err) {
      const message = err instanceof Error ? err.message : t("common_error");
      setDryRunResult({ ok: false, error: message });
      toast.error(message);
    } finally {
      setDryRunRunning(false);
    }
  }

  async function handleCopy(value: string) {
    await Clipboard.setStringAsync(value);
    toast.success(t("safe_legacy_copied"));
  }

  async function handleShare(title: string, message: string) {
    try {
      await Share.share({ title, message });
    } catch {
      // cancelled
    }
  }

  return (
    <Drawer visible={visible && bundle !== null} onClose={onClose}>
      <DrawerContent>
        <DrawerHeader>
          <DrawerTitle>{t("safe_legacy_bundle_sheet_title")}</DrawerTitle>
        </DrawerHeader>
        <DrawerScrollView>
          {bundle ? (
            <View className="gap-5 pb-4">
              <View className="rounded-2xl bg-surface p-4 gap-3">
                <Text className="text-sm font-semibold text-foreground">
                  {t("safe_legacy_share_a")}
                </Text>
                <Text
                  selectable
                  className="font-mono text-xs text-foreground bg-background rounded-xl p-3"
                >
                  {bundle.shareA}
                </Text>
                <View className="flex-row gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => void handleCopy(bundle.shareA)}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_copy_share")}
                    </Text>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() =>
                      void handleShare(t("safe_legacy_share_a"), bundle.shareA)
                    }
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_save_share")}
                    </Text>
                  </Button>
                </View>
              </View>

              <View className="rounded-2xl bg-surface p-4 gap-3 items-center">
                <Text className="text-sm font-semibold text-foreground self-start">
                  {t("safe_legacy_share_b")}
                </Text>
                <View className="rounded-2xl bg-white p-3">
                  <QRCode value={bundle.shareB} size={160} />
                </View>
                <Text
                  selectable
                  className="font-mono text-xs text-foreground bg-background rounded-xl p-3 w-full"
                >
                  {bundle.shareB}
                </Text>
                <View className="flex-row gap-2 w-full">
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => void handleCopy(bundle.shareB)}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_copy_share")}
                    </Text>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() =>
                      void handleShare(t("safe_legacy_share_b"), bundle.shareB)
                    }
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_save_share")}
                    </Text>
                  </Button>
                </View>
              </View>

              {bundle.sealedShareCEnvelopeHex ? (
                <View className="rounded-2xl bg-surface p-4 gap-3">
                  <View className="flex-row items-center justify-between gap-2">
                    <Text className="text-sm font-semibold text-foreground">
                      {isArabic
                        ? "الحصة الثالثة المشفّرة للوريث (MQK1)"
                        : "Sealed Share C Envelope (MQK1)"}
                    </Text>
                    <Badge variant="success">MQK1</Badge>
                  </View>
                  <Text
                    selectable
                    className="font-mono text-xs text-foreground bg-background rounded-xl p-3"
                  >
                    {bundle.sealedShareCEnvelopeHex}
                  </Text>
                  <View className="flex-row gap-2">
                    <Button
                      variant="secondary"
                      size="sm"
                      className="flex-1"
                      onPress={() =>
                        void handleCopy(bundle.sealedShareCEnvelopeHex!)
                      }
                    >
                      <Text className="text-sm font-semibold text-foreground">
                        {t("safe_legacy_copy_share")}
                      </Text>
                    </Button>
                    <Button
                      variant="secondary"
                      size="sm"
                      className="flex-1"
                      onPress={() =>
                        void handleShare(
                          "MQK1 Sealed Share C",
                          bundle.sealedShareCEnvelopeHex!,
                        )
                      }
                    >
                      <Text className="text-sm font-semibold text-foreground">
                        {t("safe_legacy_save_share")}
                      </Text>
                    </Button>
                  </View>
                </View>
              ) : null}

              <View className="rounded-2xl bg-surface p-4 gap-3">
                <Button
                  variant="outline"
                  size="lg"
                  disabled={dryRunRunning}
                  onPress={() => void runRecoveryDryRun()}
                >
                  <Text className="text-base font-semibold text-foreground">
                    {dryRunRunning
                      ? t("common_loading")
                      : isArabic
                        ? "اختبار الاستعادة محليًا (Dry-Run)"
                        : "Run Recovery Dry-Run"}
                  </Text>
                </Button>
                {dryRunResult ? (
                  dryRunResult.ok ? (
                    <Badge variant="success">
                      {isArabic
                        ? `تم التحقق: ${dryRunResult.passwords} كلمة مرور · ${dryRunResult.notes} ملاحظة · ${dryRunResult.totp} رمز 2FA`
                        : `Verified: ${dryRunResult.passwords} passwords · ${dryRunResult.notes} notes · ${dryRunResult.totp} 2FA codes`}
                    </Badge>
                  ) : (
                    <Text className="text-xs text-destructive">
                      {dryRunResult.error}
                    </Text>
                  )
                ) : null}
              </View>
            </View>
          ) : null}
        </DrawerScrollView>
        <DrawerFooter>
          <Button size="lg" onPress={onClose}>
            <Text className="text-base font-semibold text-primary-foreground">
              {t("common_close")}
            </Text>
          </Button>
        </DrawerFooter>
      </DrawerContent>
    </Drawer>
  );
}

export function LegacyUnlockedSheet({
  visible,
  json,
  onClose,
}: {
  visible: boolean;
  json: string | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();

  return (
    <Drawer visible={visible && json !== null} onClose={onClose}>
      <DrawerContent>
        <DrawerHeader>
          <DrawerTitle>{t("safe_legacy_title")}</DrawerTitle>
        </DrawerHeader>
        <DrawerScrollView>
          {json ? (
            <View className="gap-4 pb-4">
              <Text
                selectable
                className="font-mono text-xs text-foreground bg-surface rounded-2xl p-4"
              >
                {json}
              </Text>
              <View className="flex-row gap-2">
                <Button
                  variant="secondary"
                  size="lg"
                  className="flex-1"
                  onPress={() => {
                    void Clipboard.setStringAsync(json).then(() =>
                      toast.success(t("safe_legacy_copied")),
                    );
                  }}
                >
                  <Text className="text-base font-semibold text-foreground">
                    {t("safe_legacy_copy_share")}
                  </Text>
                </Button>
                <Button
                  variant="secondary"
                  size="lg"
                  className="flex-1"
                  onPress={() => {
                    void Share.share({
                      title: t("safe_legacy_title"),
                      message: json,
                    }).catch(() => {});
                  }}
                >
                  <Text className="text-base font-semibold text-foreground">
                    {t("safe_legacy_save_share")}
                  </Text>
                </Button>
              </View>
            </View>
          ) : null}
        </DrawerScrollView>
      </DrawerContent>
    </Drawer>
  );
}
