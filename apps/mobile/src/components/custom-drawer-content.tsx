import {
  GlobeAlt,
  LockClosed,
  Logo,
  Moon,
  ShieldCheck,
  Sparkles,
  Sun,
} from "@safe/icons/native";
import { usePathname, useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { SupportDrawer } from "@/components/support-drawer";
import { Avatar } from "@/components/ui/avatar";
import { Text } from "@/components/ui/text";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { saveThemePreference } from "@/lib/theme-preference";

export function CustomDrawerContent(props: {
  navigation: { closeDrawer: () => void };
}) {
  const insets = useSafeAreaInsets();
  const router = useRouter();
  const pathname = usePathname();
  const theme = useTheme();
  const dark = useColorScheme() === "dark";
  const { isArabic, t } = useI18n();
  const { displayName } = useAuth();
  const [supportOpen, setSupportOpen] = useState(false);

  const drawerItems = [
    {
      path: "/(app)/security-center",
      match: "/security-center",
      label: t("safe_home_security_center"),
      icon: ShieldCheck,
    },
    {
      path: "/(app)/vault/legacy",
      match: "/vault/legacy",
      label: t("safe_legacy_title"),
      icon: LockClosed,
    },
    {
      path: "/(app)/webviewer",
      match: "/webviewer",
      label: t("safe_home_protected_browser"),
      icon: GlobeAlt,
    },
    {
      path: "/(app)/vault/health",
      match: "/vault/health",
      label: t("safe_pass_health_info"),
      icon: ShieldCheck,
    },
    {
      path: "/(app)/(modal)/about-safe",
      match: "/about-safe",
      label: t("safe_vision_title"),
      icon: Sparkles,
    },
  ];

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <ScrollView
        className="flex-1"
        contentContainerStyle={{
          paddingTop: Math.max(insets.top, 24) + 8,
          paddingBottom: 16,
          paddingHorizontal: 18,
        }}
      >
        {/* Permanent Brand Logo Header */}
        <View className="flex-row items-center gap-3.5 pb-6">
          <Logo size={40} />
          <Text className="text-2xl font-bold text-foreground tracking-tight">
            {t("safe_app_name")}
          </Text>
        </View>

        <View className="mt-2 gap-1">
          {drawerItems.map((item) => {
            const active = pathname === item.match;
            const Icon = item.icon;
            return (
              <Pressable
                key={item.path}
                onPress={() => {
                  props.navigation.closeDrawer();
                  router.push(item.path as never);
                }}
                className={`flex-row items-center gap-3 rounded-xl px-3 py-3.5 ${
                  active ? "bg-surface" : "bg-transparent"
                }`}
              >
                <Icon size={20} color={active ? theme.text : theme.textMuted} />
                <Text
                  className={`text-sm ${
                    active
                      ? "font-semibold text-foreground"
                      : "text-muted-foreground"
                  }`}
                >
                  {item.label}
                </Text>
              </Pressable>
            );
          })}
        </View>
      </ScrollView>

      {/* Bottom Controls: Circular Theme button on start, Enlarged Avatar on end */}
      <View
        style={{ paddingBottom: Math.max(insets.bottom, 16) }}
        className="flex-row items-center justify-between px-5 pt-2"
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("safe_nav_theme_toggle")}
          onPress={() => void saveThemePreference(dark ? "light" : "dark")}
          className="h-12 w-12 items-center justify-center rounded-full bg-surface active:opacity-75"
        >
          {dark ? (
            <Sun size={20} color={theme.text} />
          ) : (
            <Moon size={20} color={theme.text} />
          )}
        </Pressable>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("safe_nav_profile")}
          onPress={() => {
            props.navigation.closeDrawer();
            router.navigate("/(app)/profile" as never);
          }}
          className="rounded-full active:opacity-80"
        >
          <Avatar name={displayName} size={56} />
        </Pressable>
      </View>

      <SupportDrawer
        visible={supportOpen}
        onClose={() => setSupportOpen(false)}
      />
    </View>
  );
}
