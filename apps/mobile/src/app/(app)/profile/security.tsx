import { useQueryClient } from "@tanstack/react-query";
import { useRouter } from "expo-router";
import { useEffect, useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { useLatestRulesQuery } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { clearNotificationGuardAlerts } from "@/lib/security/device-guards";
import { useProfileSettings } from "@/lib/settings/profile-settings";
import {
  isSystemAutofillEnabled,
  requestSystemAutofill,
} from "@/lib/vault/autofill-bridge";

export default function ProfileSecurityScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { isAuthenticated } = useAuth();
  const { settings, updateSetting } = useProfileSettings();
  const [autofillActive, setAutofillActive] = useState(false);

  useScreenCaptureGuard(settings.screenBlock, "profile-security");

  const rulesQuery = useLatestRulesQuery();
  const rulesVersion = rulesQuery.data?.version ?? "2026.12.29.1";

  useEffect(() => {
    void isSystemAutofillEnabled().then(setAutofillActive);
  }, []);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_security_title")} showBack />
      <ScrollView
        className="flex-1 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: 48, gap: 20 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface p-5 gap-2">
          <View className="flex-row items-center justify-between">
            <Text className="text-lg font-bold text-foreground">
              {t("safe_profile_device_title")}
            </Text>
            <Badge variant="success">MS-PQ V1</Badge>
          </View>
          <Text className="text-sm text-muted-foreground">
            {t("safe_profile_device_desc")}
          </Text>
        </View>

        {/* Vault & Device Security */}
        <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_biometric")}
            </Text>
            <Switch
              value={settings.biometricLock}
              onValueChange={(v) => updateSetting("biometricLock", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_screen_block")}
            </Text>
            <Switch
              value={settings.screenBlock}
              onValueChange={(v) => updateSetting("screenBlock", v)}
            />
          </View>
        </View>

        {/* Shield Protection Controls */}
        <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_dns_title")}
            </Text>
            <Switch
              value={settings.dnsBlocking}
              onValueChange={(v) => updateSetting("dnsBlocking", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_screen_title")}
            </Text>
            <Switch
              value={settings.screenShareGuard}
              onValueChange={(v) => updateSetting("screenShareGuard", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_notif_title")}
            </Text>
            <Switch
              value={settings.notificationAnalysis}
              onValueChange={(v) => updateSetting("notificationAnalysis", v)}
            />
          </View>
        </View>

        {/* Elder Mode & Family Guardian */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <Text className="text-lg font-bold text-foreground">
            {t("safe_elder_mode_title")}
          </Text>
          <View className="flex-row items-center justify-between py-1">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_elder_mode_toggle")}
            </Text>
            <Switch
              value={settings.elderMode}
              onValueChange={(v) => updateSetting("elderMode", v)}
            />
          </View>
          <Input
            label={t("safe_elder_guardian_label")}
            value={settings.guardianContact}
            onChangeText={(v) => updateSetting("guardianContact", v)}
            placeholder={t("safe_elder_guardian_placeholder")}
            keyboardType="phone-pad"
            inputDirection="ltr"
          />
        </View>

        {/* System & Keyboard Autofill */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_autofill_title")}
            </Text>
            {autofillActive ? (
              <Badge variant="success">
                {t("safe_shield_autofill_active")}
              </Badge>
            ) : null}
          </View>
          <Button
            variant="secondary"
            size="lg"
            onPress={() => {
              void requestSystemAutofill().then(() =>
                isSystemAutofillEnabled().then(setAutofillActive),
              );
            }}
          >
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_autofill_enable")}
            </Text>
          </Button>
        </View>

        {/* Signed Protection Rules */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_rules_title")}
            </Text>
            <Badge variant="success">v{rulesVersion}</Badge>
          </View>
          <Button
            variant="secondary"
            size="lg"
            disabled={rulesQuery.isFetching}
            onPress={() => void rulesQuery.refetch()}
          >
            <Text className="text-base font-semibold text-foreground">
              {rulesQuery.isFetching
                ? t("safe_shield_rules_syncing")
                : t("safe_shield_rules_sync")}
            </Text>
          </Button>
        </View>

        {/* Digital Legacy (Authenticated Users Only) */}
        {isAuthenticated ? (
          <Pressable
            onPress={() => router.push("/(app)/vault/legacy" as never)}
            className="rounded-2xl bg-surface p-5 flex-row items-center justify-between active:opacity-80"
          >
            <View className="flex-1 gap-1 pe-3">
              <Text className="text-base font-semibold text-foreground">
                {t("safe_legacy_title")}
              </Text>
              <Text className="text-sm text-muted-foreground">
                {t("safe_legacy_manage")}
              </Text>
            </View>
            <Badge variant="secondary">2-of-3</Badge>
          </Pressable>
        ) : null}

        <Button
          variant="secondary"
          size="lg"
          onPress={() => {
            queryClient.clear();
            void clearNotificationGuardAlerts();
            toast.success(t("safe_profile_cache_cleared"));
          }}
        >
          <Text className="text-base font-semibold text-foreground">
            {t("safe_profile_clear_cache")}
          </Text>
        </Button>
      </ScrollView>
    </View>
  );
}
