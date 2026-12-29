import React from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Text } from "@/components/ui/text";
import { PassHeroCard } from "@/components/vault/pass-hero-card";
import { useVaultShield } from "@/hooks/queries";
import { useI18n } from "@/lib/i18n";

export default function VaultScreen() {
  const { isArabic, t } = useI18n();
  const { openSection, counts } = useVaultShield();

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_title")} />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{
          flexGrow: 1,
          justifyContent: "center",
          paddingBottom: 100,
        }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="w-full max-w-[336px] self-center">
          <View className="rounded-2xl bg-surface/55 overflow-hidden">
            <PassHeroCard title={t("safe_pass_title")} />

            <View className="px-4">
              <Pressable
                onPress={() => void openSection("passwords")}
                className="items-center justify-center py-3.5 active:opacity-70"
              >
                <Text className="text-sm font-medium text-foreground">
                  {t("safe_pass_signin_info")} ({counts.passwords})
                </Text>
              </Pressable>

              <View className="h-[1px] bg-border/25" />

              <Pressable
                onPress={() => void openSection("totp")}
                className="items-center justify-center py-3.5 active:opacity-70"
              >
                <Text className="text-sm font-medium text-foreground">
                  {t("safe_pass_2fa_info")} ({counts.totp})
                </Text>
              </Pressable>

              <View className="h-[1px] bg-border/25" />

              <Pressable
                onPress={() => void openSection("notes")}
                className="items-center justify-center py-3.5 active:opacity-70"
              >
                <Text className="text-sm font-medium text-foreground">
                  {t("safe_pass_private_info")} ({counts.notes})
                </Text>
              </Pressable>

              <View className="h-[1px] bg-border/25" />

              <Pressable
                onPress={() => void openSection("health")}
                className="items-center justify-center py-3.5 active:opacity-70"
              >
                <Text className="text-sm font-medium text-foreground">
                  {t("safe_pass_health_info")} ({counts.healthScore}%)
                </Text>
              </Pressable>
            </View>
          </View>
        </View>
      </ScrollView>
    </View>
  );
}
