import { MenuLines, Moon, Sun } from "@safe/icons/native";
import { DrawerActions } from "@react-navigation/native";
import { BlurView } from "expo-blur";
import { LinearGradient } from "expo-linear-gradient";
import { useNavigation, useRouter } from "expo-router";
import React from "react";
import { Platform, Pressable, StyleSheet, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Avatar } from "@/components/ui/avatar";
import { NavigationChevron } from "@/components/ui/navigation-chevron";
import { Text } from "@/components/ui/text";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { saveThemePreference } from "@/lib/theme-preference";

export const FLOATING_HEADER_OFFSET = 64;

const HEADER_LOCATIONS = [0.0, 0.2, 0.45, 0.72, 0.9, 1.0] as const;

function buildHeaderOverlayColors(hex: string): [string, string, ...string[]] {
  const clean = hex.startsWith("#") ? hex.slice(1) : "0A0A0A";
  const full =
    clean.length === 3
      ? clean
          .split("")
          .map((c) => c + c)
          .join("")
      : clean.length === 6
        ? clean
        : "0A0A0A";
  return [
    `#${full}ff`,
    `#${full}f2`,
    `#${full}cc`,
    `#${full}80`,
    `#${full}33`,
    `#${full}00`,
  ];
}

interface HeaderProps {
  title?: string;
  showBack?: boolean;
  showProfileAvatar?: boolean;
  showThemeToggle?: boolean;
  rightSlot?: React.ReactNode;
}

export function Header({
  title,
  showBack = false,
  showProfileAvatar = false,
  showThemeToggle = false,
  rightSlot,
}: HeaderProps) {
  const insets = useSafeAreaInsets();
  const navigation = useNavigation();
  const router = useRouter();
  const theme = useTheme();
  const dark = useColorScheme() === "dark";
  const { displayName } = useAuth();
  const { t } = useI18n();

  const overlayColors = buildHeaderOverlayColors(theme.background);
  const paddingTop = Math.max(insets.top, 10) + 4;

  return (
    <View style={{ paddingTop }} className="relative z-40 px-4 pb-3">
      <LinearGradient
        colors={overlayColors}
        locations={HEADER_LOCATIONS}
        pointerEvents="none"
        style={{
          position: "absolute",
          top: 0,
          left: 0,
          right: 0,
          bottom: -14,
        }}
      />

      <View className="relative h-11 flex-row items-center justify-between">
        {title ? (
          <View
            pointerEvents="none"
            style={StyleSheet.absoluteFill}
            className="items-center justify-center px-16"
          >
            <Text
              className="text-base font-semibold text-foreground text-center"
              numberOfLines={1}
            >
              {title}
            </Text>
          </View>
        ) : null}

        {showBack ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("safe_common_back")}
            onPress={() =>
              router.canGoBack()
                ? router.back()
                : router.replace("/(app)/(drawer)/(tabs)")
            }
            className="h-11 w-11 items-center justify-center rounded-xl bg-surface/80 overflow-hidden border border-border/40 active:opacity-75"
          >
            {Platform.OS !== "web" ? (
              <BlurView
                intensity={24}
                tint={dark ? "dark" : "light"}
                pointerEvents="none"
                style={StyleSheet.absoluteFill}
              />
            ) : null}
            <NavigationChevron toward="start" size={20} color={theme.text} />
          </Pressable>
        ) : (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("safe_nav_menu")}
            onPress={() => navigation.dispatch(DrawerActions.toggleDrawer())}
            className="h-11 w-11 items-center justify-center rounded-xl bg-surface/80 overflow-hidden border border-border/40 active:opacity-75"
          >
            {Platform.OS !== "web" ? (
              <BlurView
                intensity={24}
                tint={dark ? "dark" : "light"}
                pointerEvents="none"
                style={StyleSheet.absoluteFill}
              />
            ) : null}
            <MenuLines size={20} color={theme.text} />
          </Pressable>
        )}

        <View className="flex-row items-center gap-2">
          {rightSlot}
          {showThemeToggle ? (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={t("safe_nav_theme_toggle")}
              onPress={() => void saveThemePreference(dark ? "light" : "dark")}
              className="h-11 w-11 items-center justify-center rounded-xl bg-surface/80 overflow-hidden border border-border/40 active:opacity-75"
            >
              {Platform.OS !== "web" ? (
                <BlurView
                  intensity={24}
                  tint={dark ? "dark" : "light"}
                  pointerEvents="none"
                  style={StyleSheet.absoluteFill}
                />
              ) : null}
              {dark ? (
                <Sun size={18} color={theme.text} />
              ) : (
                <Moon size={18} color={theme.text} />
              )}
            </Pressable>
          ) : null}
          {showProfileAvatar ? (
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={t("safe_nav_profile")}
              onPress={() => router.push("/(app)/profile")}
              className="h-11 w-11 items-center justify-center rounded-xl bg-surface/80 overflow-hidden border border-border/40 active:opacity-75"
            >
              {Platform.OS !== "web" ? (
                <BlurView
                  intensity={24}
                  tint={dark ? "dark" : "light"}
                  pointerEvents="none"
                  style={StyleSheet.absoluteFill}
                />
              ) : null}
              <Avatar name={displayName} size="sm" />
            </Pressable>
          ) : null}
        </View>
      </View>
    </View>
  );
}
