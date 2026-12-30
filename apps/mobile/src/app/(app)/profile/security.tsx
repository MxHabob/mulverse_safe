import { useRouter } from "expo-router";
import { useEffect, useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useLatestRulesQuery } from "@/hooks/queries";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import {
  isSystemAutofillEnabled,
  requestSystemAutofill,
} from "@/lib/vault/autofill-bridge";

export default function ProfileSecurityScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const { isAuthenticated } = useAuth();
  const [biometricLock, setBiometricLock] = useState(true);
  const [screenBlock, setScreenBlock] = useState(true);
  const [dnsBlocking, setDnsBlocking] = useState(true);
  const [screenShareGuard, setScreenShareGuard] = useState(true);
  const [notificationAnalysis, setNotificationAnalysis] = useState(true);
  const [autofillActive, setAutofillActive] = useState(false);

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
        className="flex-1 px-4 pt-3"
        contentContainerStyle={{ paddingBottom: 48, gap: 16 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface p-4 gap-2">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-bold text-foreground">
              {t("safe_profile_device_title")}
            </Text>
            <Badge variant="success">Ed25519 + SQLCipher</Badge>
          </View>
          <Text className="text-xs text-muted-foreground">
            {t("safe_profile_device_desc")}
          </Text>
        </View>

        {/* Vault & Device Security */}
        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_biometric")}
            </Text>
            <Switch value={biometricLock} onValueChange={setBiometricLock} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_screen_block")}
            </Text>
            <Switch value={screenBlock} onValueChange={setScreenBlock} />
          </View>
        </View>

        {/* Shield Protection Controls */}
        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_dns_title")}
            </Text>
            <Switch value={dnsBlocking} onValueChange={setDnsBlocking} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_screen_title")}
            </Text>
            <Switch
              value={screenShareGuard}
              onValueChange={setScreenShareGuard}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_notif_title")}
            </Text>
            <Switch
              value={notificationAnalysis}
              onValueChange={setNotificationAnalysis}
            />
          </View>
        </View>

        {/* System & Keyboard Autofill */}
        <View className="rounded-2xl bg-surface p-4 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-sm font-semibold text-foreground">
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
        <View className="rounded-2xl bg-surface p-4 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-sm font-semibold text-foreground">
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
            className="rounded-2xl bg-surface p-4 flex-row items-center justify-between active:opacity-80"
          >
            <View className="flex-1 gap-1 pe-3">
              <Text className="text-sm font-semibold text-foreground">
                {t("safe_legacy_title")}
              </Text>
              <Text className="text-xs text-muted-foreground">
                {t("safe_legacy_manage")}
              </Text>
            </View>
            <Badge variant="secondary">2-of-3</Badge>
          </Pressable>
        ) : null}
      </ScrollView>
    </View>
  );
}
