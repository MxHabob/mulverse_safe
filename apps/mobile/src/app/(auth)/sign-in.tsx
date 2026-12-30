import { LockClosed, User } from "@safe/icons/native";
import { useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Header } from "@/components/header";
import { SupportDrawer } from "@/components/support-drawer";
import { AnimatedLogo } from "@/components/ui/animated-logo";
import { Text } from "@/components/ui/text";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export default function SignInScreen() {
  const router = useRouter();
  const insets = useSafeAreaInsets();
  const theme = useTheme();
  const { isArabic, t } = useI18n();
  const [supportOpen, setSupportOpen] = useState(false);
  const [agreed, setAgreed] = useState(true);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header
        showBack
        showThemeToggle
        rightSlot={
          <Pressable
            accessibilityRole="button"
            onPress={() => setSupportOpen(true)}
            className="h-11 items-center justify-center rounded-xl bg-surface/80 border border-border/40 px-4 active:opacity-75"
          >
            <Text className="text-sm font-medium text-foreground">
              {t("safe_nav_support")}
            </Text>
          </Pressable>
        }
      />

      <View
        className="flex-1 px-6"
        style={{ paddingBottom: Math.max(insets.bottom, 20) + 8 }}
      >
        {/* Center Hero: Large Animated SVG Logo + Bold Wordmark */}
        <View className="flex-1 items-center justify-center pb-4">
          <AnimatedLogo size={220} />
          <Text className="mt-8 text-3xl font-extrabold tracking-[4px] text-foreground text-center">
            MULVERSE SAFE
          </Text>
        </View>

        {/* Bottom Action Pills + Terms */}
        <View className="gap-3 w-full max-w-md self-center">
          <Pressable
            onPress={() => router.push("/(auth)/email-auth" as never)}
            className="h-12 items-center justify-center rounded-xl bg-foreground px-5 active:opacity-85"
          >
            <View className="absolute start-5">
              <User size={18} color={theme.background} />
            </View>
            <Text className="text-sm font-semibold text-background">
              {t("safe_auth_continue_email")}
            </Text>
          </Pressable>

          <Pressable
            onPress={() => router.replace("/(app)/(drawer)/(tabs)")}
            className="h-12 items-center justify-center rounded-xl bg-surface px-5 active:opacity-85"
          >
            <View className="absolute start-5">
              <LockClosed size={18} color={theme.textSecondary} />
            </View>
            <Text className="text-sm font-semibold text-foreground">
              {t("safe_auth_guest_mode")}
            </Text>
          </Pressable>

          <View className="flex-row items-center justify-center gap-2.5 pt-2 px-2">
            <Pressable
              onPress={() => setAgreed((v) => !v)}
              className={`h-4 w-4 rounded-full border items-center justify-center ${
                agreed
                  ? "border-foreground bg-foreground"
                  : "border-muted-foreground"
              }`}
            >
              {agreed ? (
                <View className="h-1.5 w-1.5 rounded-full bg-background" />
              ) : null}
            </Pressable>
            <View className="flex-row flex-wrap items-center justify-center gap-1 flex-shrink">
              <Pressable onPress={() => setAgreed((v) => !v)}>
                <Text className="text-xs text-muted-foreground">
                  {t("safe_auth_terms_agree")}
                </Text>
              </Pressable>
              <Pressable
                onPress={() =>
                  router.push({
                    pathname: "/(app)/webviewer",
                    params: {
                      page: "terms",
                      url: "https://www.mulverse.com/p/safe/terms",
                      title: t("safe_legal_terms"),
                    },
                  } as never)
                }
              >
                <Text className="text-xs font-medium text-foreground underline">
                  {t("safe_legal_terms")}
                </Text>
              </Pressable>
              <Text className="text-xs text-muted-foreground">•</Text>
              <Pressable
                onPress={() =>
                  router.push({
                    pathname: "/(app)/webviewer",
                    params: {
                      page: "privacy",
                      url: "https://www.mulverse.com/p/safe/privacy",
                      title: t("safe_legal_privacy"),
                    },
                  } as never)
                }
              >
                <Text className="text-xs font-medium text-foreground underline">
                  {t("safe_legal_privacy")}
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </View>

      <SupportDrawer
        visible={supportOpen}
        onClose={() => setSupportOpen(false)}
      />
    </View>
  );
}
