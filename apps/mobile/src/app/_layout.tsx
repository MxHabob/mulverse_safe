import {
  IBMPlexSansArabic_400Regular,
  IBMPlexSansArabic_500Medium,
  IBMPlexSansArabic_600SemiBold,
  IBMPlexSansArabic_700Bold,
} from "@expo-google-fonts/ibm-plex-sans-arabic";
import {
  JetBrainsMono_400Regular,
  JetBrainsMono_500Medium,
  JetBrainsMono_600SemiBold,
  JetBrainsMono_700Bold,
} from "@expo-google-fonts/jetbrains-mono";
import { useFonts } from "expo-font";
import React, { useEffect, useMemo, useState } from "react";
import "../global.css";
import { DarkTheme, DefaultTheme, Stack, ThemeProvider } from "expo-router";
import * as SplashScreen from "expo-splash-screen";
import * as SystemUI from "expo-system-ui";
import { Platform, Pressable, View } from "react-native";
import { Text } from "@/components/ui/text";
import {
  AppErrorBoundary,
  type ErrorFallbackProps,
} from "@/components/ui/error-boundary";
import { SupportDrawer } from "@/components/support-drawer";
import { OfflineStatusBanner } from "@/components/ui/offline-status-banner";
import { useLatestRulesQuery } from "@/hooks/queries";
import { useShakeToReport } from "@/hooks/use-shake-to-report";
import { ThemedStatusBar } from "@/components/ui/themed-status-bar";
import { ToastProvider } from "@/components/ui/toast";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import {
  getNetworkStatus,
  subscribeToNetworkStatus,
} from "@/lib/network/online-manager";
import {
  applyThemePreference,
  loadThemePreference,
} from "@/lib/theme-preference";
import { AppProviders } from "@/providers/app-providers";

void SplashScreen.preventAutoHideAsync().catch(() => {});

export default function RootLayout() {
  return (
    <AppErrorBoundary fallback={StartupErrorFallback}>
      <AppProviders>
        <RootLayoutContent />
      </AppProviders>
    </AppErrorBoundary>
  );
}

function StartupErrorFallback({
  error,
  resetErrorBoundary,
}: ErrorFallbackProps) {
  const { t } = useI18n();
  return (
    <View className="flex-1 items-center justify-center bg-background px-6">
      <Text className="text-center text-xl font-semibold text-foreground">
        {t("common_error")}
      </Text>
      {__DEV__ ? (
        <Text className="mt-3 text-center text-muted-foreground">
          {error.message}
        </Text>
      ) : null}
      <Pressable
        accessibilityRole="button"
        onPress={resetErrorBoundary}
        className="mt-6 rounded-md bg-primary px-5 py-3"
      >
        <Text className="font-semibold text-primary-foreground">
          {t("common_retry")}
        </Text>
      </Pressable>
    </View>
  );
}

function RootLayoutContent() {
  const [fontsLoaded, fontError] = useFonts({
    IBMPlexSansArabic_400Regular,
    IBMPlexSansArabic_500Medium,
    IBMPlexSansArabic_600SemiBold,
    IBMPlexSansArabic_700Bold,
    JetBrainsMono_400Regular,
    JetBrainsMono_500Medium,
    JetBrainsMono_600SemiBold,
    JetBrainsMono_700Bold,
  });
  const [isThemeReady, setIsThemeReady] = useState(false);
  const [shakeSupportOpen, setShakeSupportOpen] = useState(false);
  const [isOffline, setIsOffline] = useState(() => {
    const status = getNetworkStatus();
    return status.isKnown && !status.isOnline;
  });
  const colorScheme = useColorScheme();
  const isDark = colorScheme === "dark";
  const currentColors = useTheme();
  const { isArabic, isReady: isLocaleReady, locale, t } = useI18n();
  const direction = isArabic ? "rtl" : "ltr";
  const isReady =
    isThemeReady && isLocaleReady && (fontsLoaded || Boolean(fontError));

  useLatestRulesQuery();
  useShakeToReport(() => setShakeSupportOpen(true), isReady);

  const navigationTheme = useMemo(() => {
    const base = isDark ? DarkTheme : DefaultTheme;
    return {
      ...base,
      colors: {
        ...base.colors,
        background: currentColors.background,
        card: currentColors.card,
        text: currentColors.text,
        border: currentColors.border,
        primary: currentColors.primary,
        notification: String(base.colors.notification),
      },
    };
  }, [
    isDark,
    currentColors.background,
    currentColors.border,
    currentColors.card,
    currentColors.primary,
    currentColors.text,
  ]);

  useEffect(() => {
    return subscribeToNetworkStatus((status) => {
      setIsOffline(status.isKnown && !status.isOnline);
    });
  }, []);

  useEffect(() => {
    loadThemePreference()
      .then(applyThemePreference)
      .catch(() => {})
      .finally(() => setIsThemeReady(true));
  }, []);

  useEffect(() => {
    if (!isReady || Platform.OS === "web") return;
    void SystemUI.setBackgroundColorAsync(currentColors.background).catch(
      () => {},
    );
  }, [isReady, currentColors.background]);

  useEffect(() => {
    if (isReady) void SplashScreen.hideAsync().catch(() => {});
  }, [isReady]);

  if (!isReady) return null;

  return (
    <ThemeProvider value={navigationTheme}>
      <ThemedStatusBar />
      <View
        key={locale}
        className={isDark ? "flex-1 dark" : "flex-1"}
        style={{
          flex: 1,
          backgroundColor: currentColors.background,
        }}
      >
        <ToastProvider>
          <Stack
            screenOptions={{
              headerShown: false,
              animation: isArabic ? "slide_from_left" : "slide_from_right",
              contentStyle: {
                backgroundColor: currentColors.background,
                direction,
              },
            }}
          >
            <Stack.Screen name="index" options={{ headerShown: false }} />
            <Stack.Screen name="(auth)" options={{ headerShown: false }} />
            <Stack.Screen name="(app)" options={{ headerShown: false }} />
            <Stack.Screen
              name="+not-found"
              options={{ title: t("common_error"), headerShown: true }}
            />
          </Stack>
          <OfflineStatusBanner visible={isOffline} />
          <SupportDrawer
            visible={shakeSupportOpen}
            onClose={() => setShakeSupportOpen(false)}
            triggeredByShake
          />
        </ToastProvider>
      </View>
    </ThemeProvider>
  );
}
