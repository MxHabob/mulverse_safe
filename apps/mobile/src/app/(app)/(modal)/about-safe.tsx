import { Logo } from "@safe/icons/native";
import { useRouter } from "expo-router";
import React from "react";
import { ScrollView, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import Svg, { Polygon } from "react-native-svg";
import { Header } from "@/components/header";
import { Button } from "@/components/ui/button";
import { Text } from "@/components/ui/text";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

const MULVERSE_URL = "https://mulverse.com";

export default function AboutSafeScreen() {
  const router = useRouter();
  const insets = useSafeAreaInsets();
  const theme = useTheme();
  const isDark = useColorScheme() === "dark";
  const { t, isArabic } = useI18n();

  const accentFill = theme.primary;
  const accentOpacity = isDark ? 0.16 : 0.12;

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      {/* Top-End Stepped Geometric Corner Accent */}
      <View
        pointerEvents="none"
        style={{
          position: "absolute",
          top: 0,
          right: isArabic ? undefined : 0,
          left: isArabic ? 0 : undefined,
          width: 260,
          height: 88,
          transform: [{ scaleX: isArabic ? -1 : 1 }],
        }}
      >
        <Svg
          width="100%"
          height="100%"
          viewBox="0 0 100 100"
          preserveAspectRatio="none"
        >
          <Polygon
            points="0,0 100,0 100,100 76,100 76,70 57,70 57,42 8,42"
            fill={accentFill}
            fillOpacity={accentOpacity}
          />
        </Svg>
      </View>

      {/* Bottom-Start Stepped Geometric Corner Accent */}
      <View
        pointerEvents="none"
        style={{
          position: "absolute",
          bottom: 0,
          left: isArabic ? undefined : 0,
          right: isArabic ? 0 : undefined,
          width: 200,
          height: 96,
          transform: [{ scaleX: isArabic ? -1 : 1 }],
        }}
      >
        <Svg
          width="100%"
          height="100%"
          viewBox="0 0 100 100"
          preserveAspectRatio="none"
        >
          <Polygon
            points="0,0 24,0 24,28 45,28 45,56 66,56 66,82 100,82 100,100 0,100"
            fill={accentFill}
            fillOpacity={accentOpacity}
          />
        </Svg>
      </View>

      <Header showBack title={t("safe_vision_title")} />

      <ScrollView
        showsVerticalScrollIndicator={false}
        contentContainerStyle={{
          flexGrow: 1,
          justifyContent: "center",
          paddingHorizontal: 22,
          paddingTop: 16,
          paddingBottom: Math.max(insets.bottom, 16) + 24,
        }}
      >
        <View className="my-auto py-4">
          <View className="items-center pb-6">
            <Logo size={88} />
            <Text className="mt-3.5 text-center text-3xl font-extrabold tracking-tight text-foreground">
              {t("safe_app_name")}
            </Text>
            <Text className="mt-1 text-center text-xs font-bold uppercase tracking-widest text-primary">
              {t("safe_vision_badge")}
            </Text>
          </View>

          <View className="gap-3.5">
            <Text className="text-start text-xl font-extrabold leading-tight text-foreground">
              {t("safe_vision_heading")}
            </Text>
            <Text className="text-start text-[15px] leading-6 text-foreground/85">
              {t("safe_vision_desc_1")}
            </Text>
            <Text className="text-start text-[15px] leading-6 text-foreground/85">
              {t("safe_vision_desc_2")}
            </Text>
            <Text className="text-start text-[15px] leading-6 text-foreground/85">
              {t("safe_vision_desc_3")}
            </Text>
            <Text className="text-start text-[15px] font-bold leading-6 text-foreground">
              {t("safe_vision_desc_4")}
            </Text>
          </View>
        </View>

        <View className="mt-6 flex-row items-center gap-2.5">
          <Button
            variant="secondary"
            size="lg"
            onPress={() => router.back()}
            style={{ flex: 1 }}
          >
            <Text className="text-sm font-semibold text-foreground">
              {t("safe_vision_later")}
            </Text>
          </Button>
          <Button
            size="lg"
            onPress={() =>
              router.push({
                pathname: "/(app)/webviewer",
                params: {
                  page: "mulverse",
                  url: MULVERSE_URL,
                  title: t("safe_vision_title"),
                },
              })
            }
            style={{ flex: 1.4 }}
          >
            <Text className="text-sm font-semibold text-primary-foreground">
              {t("safe_vision_cta")}
            </Text>
          </Button>
        </View>
      </ScrollView>
    </View>
  );
}
