import * as Clipboard from "expo-clipboard";
import { useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, View } from "react-native";
import { Header } from "@/components/header";
import { Button } from "@/components/ui/button";
import { KeyboardAwareView } from "@/components/ui/keyboard-aware-view";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { LegacyClaimForm } from "@/components/vault/legacy-claim-form";
import { LegacySetupForm } from "@/components/vault/legacy-setup-form";
import {
  LegacyBundleSheet,
  LegacyUnlockedSheet,
} from "@/components/vault/legacy-sheets";
import { useDigitalLegacy } from "@/hooks/queries/use-digital-legacy";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { bytesToHex } from "@/lib/vault/vault-crypto";
import {
  authenticateVault,
  getOrCreateDerivedVaultKeys,
} from "@/lib/vault/vault-store";

export default function VaultLegacyScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const toast = useToast();
  const { isAuthenticated } = useAuth();
  const [section, setSection] = useState<"setup" | "claim">("setup");
  const [dismissedBundle, setDismissedBundle] = useState<object | null>(null);
  const [dismissedUnlocked, setDismissedUnlocked] = useState<string | null>(
    null,
  );

  const {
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
    generatedBundle,
    claimedPayload,
    plan,
    isLoadingPlan,
    grants,
    isSaving,
    createPlan,
    revokePlan,
    rejectRequest,
    requestUnlock,
    claimApprovedPackage,
    shareInputOne,
    setShareInputOne,
    shareInputTwo,
    setShareInputTwo,
    unlockedExportJson,
    combineOffline,
  } = useDigitalLegacy();

  useScreenCaptureGuard(true, "vault-legacy");

  async function handleCopyMyMqk1() {
    try {
      const ok = await authenticateVault(t("safe_vault_unlock_prompt"));
      if (!ok) return;
      const { derived } = await getOrCreateDerivedVaultKeys();
      await Clipboard.setStringAsync(bytesToHex(derived.userKemPublicBlob));
      toast.success(t("safe_legacy_copied"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    }
  }

  const bundleSheetOpen =
    generatedBundle !== null && dismissedBundle !== generatedBundle;
  const unlockedSheetOpen =
    unlockedExportJson !== null && dismissedUnlocked !== unlockedExportJson;

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_legacy_title")} showBack />

      <KeyboardAwareView
        contentContainerStyle={{ flexGrow: 1, paddingBottom: 44 }}
      >
        <View className="px-5 pt-4 gap-5 w-full max-w-xl self-center">
          {/* Tab Switcher */}
          <View className="flex-row rounded-2xl bg-surface p-1 gap-1">
            {(["setup", "claim"] as const).map((tabKey) => {
              const active = section === tabKey;
              return (
                <Pressable
                  key={tabKey}
                  onPress={() => setSection(tabKey)}
                  className={`flex-1 items-center justify-center rounded-xl py-2.5 ${
                    active ? "bg-background" : ""
                  }`}
                >
                  <Text
                    className={`text-sm font-semibold ${
                      active ? "text-foreground" : "text-muted-foreground"
                    }`}
                  >
                    {tabKey === "setup"
                      ? t("safe_legacy_tab_setup")
                      : t("safe_legacy_tab_claim")}
                  </Text>
                </Pressable>
              );
            })}
          </View>

          {section === "setup" ? (
            !isAuthenticated ? (
              <Button size="lg" onPress={() => router.push("/(auth)/sign-in")}>
                <Text className="text-base font-semibold text-primary-foreground">
                  {t("safe_legacy_signin_to_add")}
                </Text>
              </Button>
            ) : (
              <LegacySetupForm
                {...{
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
                  onCopyMyMqk1: () => void handleCopyMyMqk1(),
                  plan,
                  isLoadingPlan,
                  isSaving,
                  hasBundle: generatedBundle !== null,
                  onCreatePlan: () => {
                    setDismissedBundle(null);
                    createPlan();
                  },
                  onRevokePlan: revokePlan,
                  onRejectRequest: rejectRequest,
                  onOpenBundleSheet: () => setDismissedBundle(null),
                }}
              />
            )
          ) : (
            <LegacyClaimForm
              {...{
                grants,
                shareInputOne,
                setShareInputOne,
                shareInputTwo,
                setShareInputTwo,
                generatedBundle,
                claimedPayload,
                hasUnlockedExport: unlockedExportJson !== null,
                onRequestUnlock: requestUnlock,
                onClaimApprovedPackage: claimApprovedPackage,
                onCombineOffline: (target) => {
                  setDismissedUnlocked(null);
                  void combineOffline(target);
                },
                onOpenUnlockedSheet: () => setDismissedUnlocked(null),
              }}
            />
          )}
        </View>
      </KeyboardAwareView>

      <LegacyBundleSheet
        visible={bundleSheetOpen}
        bundle={generatedBundle}
        onClose={() => setDismissedBundle(generatedBundle)}
      />

      <LegacyUnlockedSheet
        visible={unlockedSheetOpen}
        json={unlockedExportJson}
        onClose={() => setDismissedUnlocked(unlockedExportJson)}
      />
    </View>
  );
}
