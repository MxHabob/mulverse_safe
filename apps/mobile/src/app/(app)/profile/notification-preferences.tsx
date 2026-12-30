import { ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";
import { useProfileSettings } from "@/lib/settings/profile-settings";

export default function ProfileNotificationPreferencesScreen() {
  const { isArabic, t } = useI18n();
  const { settings, updateSetting } = useProfileSettings();

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_notifications_title")} showBack />
      <ScrollView
        className="flex-1 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: 48, gap: 20 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_notif_scam")}
            </Text>
            <Switch
              value={settings.scamAlerts}
              onValueChange={(v) => updateSetting("scamAlerts", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_notif_title")}
            </Text>
            <Switch
              value={settings.appNotifGuard}
              onValueChange={(v) => updateSetting("appNotifGuard", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_shield_screen_title")}
            </Text>
            <Switch
              value={settings.screenAlerts}
              onValueChange={(v) => updateSetting("screenAlerts", v)}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_notif_rules")}
            </Text>
            <Switch
              value={settings.ruleUpdates}
              onValueChange={(v) => updateSetting("ruleUpdates", v)}
            />
          </View>
        </View>
      </ScrollView>
    </View>
  );
}
