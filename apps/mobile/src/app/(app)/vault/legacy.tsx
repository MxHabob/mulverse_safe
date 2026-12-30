import React, { useState } from "react";
import { Pressable, View } from "react-native";
import QRCode from "react-native-qrcode-svg";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { KeyboardAwareView } from "@/components/ui/keyboard-aware-view";
import { Text } from "@/components/ui/text";
import { useDigitalLegacy } from "@/hooks/queries/use-digital-legacy";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import type { LegacyMode } from "@/lib/api/legacy";
import { useI18n } from "@/lib/i18n";

export default function VaultLegacyScreen() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();
  const [section, setSection] = useState<"setup" | "claim">("setup");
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
    generatedBundle,
    claimedPayload,
    plan,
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

  const modes: { id: LegacyMode; label: string }[] = [
    { id: "single_paper", label: t("safe_legacy_mode_paper") },
    { id: "dual_heir", label: t("safe_legacy_mode_dual") },
  ];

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
          {/* Mode Switcher */}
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
            <View className="gap-5">
              {/* Pending Unlock Alert */}
              {plan?.pending_requests.map((req) => (
                <View
                  key={req.id}
                  className="rounded-2xl bg-surface p-4 gap-3 border border-destructive/40"
                >
                  <View className="flex-row items-center justify-between">
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_pending_alert")}
                    </Text>
                    <Badge variant="destructive">{req.heir_email}</Badge>
                  </View>
                  <Button
                    variant="destructive"
                    size="lg"
                    onPress={() => rejectRequest(req.id)}
                  >
                    <Text className="text-base font-semibold text-destructive-foreground">
                      {t("safe_legacy_reject_btn")}
                    </Text>
                  </Button>
                </View>
              ))}

              {/* Active Plan Summary */}
              {plan ? (
                <View className="rounded-2xl bg-surface p-4 gap-3">
                  <View className="flex-row items-center justify-between">
                    <Text className="text-base font-semibold text-foreground">
                      {t("safe_legacy_active_plan")}
                    </Text>
                    <Badge variant="success">v{plan.key_version}</Badge>
                  </View>
                  {plan.heirs.map((h) => (
                    <View
                      key={h.id}
                      className="flex-row items-center justify-between py-1"
                    >
                      <Text className="text-sm text-foreground">{h.name}</Text>
                      <Text className="text-xs text-muted-foreground">
                        {h.email}
                      </Text>
                    </View>
                  ))}
                  <Button
                    variant="secondary"
                    size="lg"
                    onPress={() => revokePlan(plan.id)}
                  >
                    <Text className="text-base font-semibold text-foreground">
                      {t("safe_legacy_revoke_btn")}
                    </Text>
                  </Button>
                </View>
              ) : null}

              {/* Generated Shares & QR */}
              {generatedBundle ? (
                <View className="rounded-2xl bg-surface p-4 gap-4">
                  <View className="gap-1.5">
                    <Text className="text-xs font-semibold text-muted-foreground">
                      {t("safe_legacy_share_a")}
                    </Text>
                    <Text
                      selectable
                      className="font-mono text-xs text-foreground bg-background rounded-xl p-3"
                    >
                      {generatedBundle.shareA}
                    </Text>
                  </View>

                  <View className="gap-2 items-center">
                    <Text className="text-xs font-semibold text-muted-foreground self-start">
                      {t("safe_legacy_share_b")}
                    </Text>
                    <View className="rounded-2xl bg-white p-3">
                      <QRCode value={generatedBundle.shareB} size={156} />
                    </View>
                    <Text
                      selectable
                      className="font-mono text-xs text-foreground bg-background rounded-xl p-3 w-full"
                    >
                      {generatedBundle.shareB}
                    </Text>
                  </View>
                </View>
              ) : null}

              {/* Clean Form matching create-credential.tsx */}
              <View className="gap-2.5">
                {modes.map((m) => {
                  const selected = mode === m.id;
                  return (
                    <Pressable
                      key={m.id}
                      onPress={() => setMode(m.id)}
                      className={`rounded-2xl px-4 py-3.5 flex-row items-center justify-between ${
                        selected
                          ? "bg-surface border border-primary/50"
                          : "bg-surface"
                      }`}
                    >
                      <Text className="text-sm font-medium text-foreground flex-1 pe-2">
                        {m.label}
                      </Text>
                      <View
                        className="h-4 w-4 rounded-full border-2 items-center justify-center"
                        style={{
                          borderColor: selected ? theme.primary : theme.border,
                        }}
                      >
                        {selected ? (
                          <View
                            className="h-2 w-2 rounded-full"
                            style={{ backgroundColor: theme.primary }}
                          />
                        ) : null}
                      </View>
                    </Pressable>
                  );
                })}
              </View>

              <Input
                label={t("safe_legacy_heir_name")}
                value={heirName}
                onChangeText={setHeirName}
                placeholder={t("safe_legacy_heir_name")}
              />

              <Input
                label={t("safe_legacy_heir_email")}
                value={heirEmail}
                onChangeText={setHeirEmail}
                placeholder="heir@example.com"
                autoCapitalize="none"
                keyboardType="email-address"
                inputDirection="ltr"
              />

              {mode === "dual_heir" ? (
                <>
                  <Input
                    label={t("safe_legacy_co_heir_name")}
                    value={coHeirName}
                    onChangeText={setCoHeirName}
                    placeholder={t("safe_legacy_co_heir_name")}
                  />
                  <Input
                    label={t("safe_legacy_co_heir_email")}
                    value={coHeirEmail}
                    onChangeText={setCoHeirEmail}
                    placeholder="guardian@example.com"
                    autoCapitalize="none"
                    keyboardType="email-address"
                    inputDirection="ltr"
                  />
                </>
              ) : null}

              <Button
                size="lg"
                disabled={isSaving}
                onPress={createPlan}
                className="mt-1"
              >
                <Text className="text-base font-semibold text-primary-foreground">
                  {t("safe_legacy_create_btn")}
                </Text>
              </Button>
            </View>
          ) : (
            <View className="gap-5">
              {grants.length === 0 ? (
                <View className="rounded-2xl bg-surface p-5 items-center">
                  <Text className="text-sm text-muted-foreground text-center">
                    {t("safe_legacy_no_grants")}
                  </Text>
                </View>
              ) : (
                grants.map((g) => (
                  <View
                    key={g.plan_id}
                    className="rounded-2xl bg-surface p-4 gap-3"
                  >
                    <View className="flex-row items-center justify-between">
                      <Text className="text-sm font-semibold text-foreground">
                        {g.owner_email}
                      </Text>
                      <Badge variant="secondary">#{g.share_index}</Badge>
                    </View>
                    <Button
                      variant="secondary"
                      size="lg"
                      onPress={() =>
                        g.latest_request
                          ? claimApprovedPackage(g.plan_id)
                          : requestUnlock(g.plan_id)
                      }
                    >
                      <Text className="text-base font-semibold text-foreground">
                        {t("safe_legacy_request_unlock")}
                      </Text>
                    </Button>
                  </View>
                ))
              )}

              <Input
                label={t("safe_legacy_share_one_ph")}
                value={shareInputOne}
                onChangeText={setShareInputOne}
                placeholder="MSPQV-SH1-..."
                autoCapitalize="none"
                inputDirection="ltr"
              />

              <Input
                label={t("safe_legacy_share_two_ph")}
                value={shareInputTwo}
                onChangeText={setShareInputTwo}
                placeholder="MSPQV-SH1-..."
                autoCapitalize="none"
                inputDirection="ltr"
              />

              {claimedPayload || generatedBundle ? (
                <Button
                  size="lg"
                  onPress={() => {
                    const target = claimedPayload ?? generatedBundle;
                    if (!target) return;
                    void combineOffline(
                      target.wrappedVmk,
                      target.wrappedVmkNonce,
                    );
                  }}
                >
                  <Text className="text-base font-semibold text-primary-foreground">
                    {t("safe_legacy_combine_btn")}
                  </Text>
                </Button>
              ) : null}

              {unlockedExportJson ? (
                <Text
                  selectable
                  className="font-mono text-xs text-foreground bg-surface rounded-2xl p-4"
                >
                  {unlockedExportJson}
                </Text>
              ) : null}
            </View>
          )}
        </View>
      </KeyboardAwareView>
    </View>
  );
}
