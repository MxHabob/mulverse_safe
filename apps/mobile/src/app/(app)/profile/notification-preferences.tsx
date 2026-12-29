import { useState } from "react";
import { ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";

export default function ProfileNotificationPreferencesScreen() {
  const { isArabic, t } = useI18n();
  const [scamAlerts, setScamAlerts] = useState(true);
  const [appNotifGuard, setAppNotifGuard] = useState(true);
  const [screenAlerts, setScreenAlerts] = useState(true);
  const [ruleUpdates, setRuleUpdates] = useState(true);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_notifications_title")} showBack />
      <ScrollView
        className="flex-1 px-4 pt-3"
        contentContainerStyle={{ paddingBottom: 48, gap: 16 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_notif_scam")}
            </Text>
            <Switch value={scamAlerts} onValueChange={setScamAlerts} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_notif_title")}
            </Text>
            <Switch value={appNotifGuard} onValueChange={setAppNotifGuard} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_screen_title")}
            </Text>
            <Switch value={screenAlerts} onValueChange={setScreenAlerts} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_notif_rules")}
            </Text>
            <Switch value={ruleUpdates} onValueChange={setRuleUpdates} />
          </View>
        </View>
      </ScrollView>
    </View>
  );
}
