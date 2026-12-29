import { useState } from "react";
import { ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Button } from "@/components/ui/button";
import { LanguageToggle } from "@/components/ui/language-toggle";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useI18n } from "@/lib/i18n";
import { saveThemePreference } from "@/lib/theme-preference";

export default function ProfilePreferencesScreen() {
  const { isArabic, t } = useI18n();
  const dark = useColorScheme() === "dark";
  const [autoLock, setAutoLock] = useState(true);
  const [clearClipboard, setClearClipboard] = useState(true);
  const [haptics, setHaptics] = useState(true);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_prefs_title")} showBack />
      <ScrollView
        className="flex-1 px-4 pt-3"
        contentContainerStyle={{ paddingBottom: 48, gap: 16 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground">
              {t("safe_profile_lang_label")}
            </Text>
            <LanguageToggle />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground">
              {t("safe_profile_theme_label")}
            </Text>
            <Button
              variant="secondary"
              size="sm"
              onPress={() => void saveThemePreference(dark ? "light" : "dark")}
            >
              <Text className="text-xs font-semibold text-foreground">
                {dark
                  ? t("safe_profile_theme_light")
                  : t("safe_profile_theme_dark")}
              </Text>
            </Button>
          </View>
        </View>

        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_autolock")}
            </Text>
            <Switch value={autoLock} onValueChange={setAutoLock} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_clipboard")}
            </Text>
            <Switch value={clearClipboard} onValueChange={setClearClipboard} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_haptics")}
            </Text>
            <Switch value={haptics} onValueChange={setHaptics} />
          </View>
        </View>
      </ScrollView>
    </View>
  );
}
