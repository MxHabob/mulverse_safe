import React from "react";
import { ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Text } from "@/components/ui/text";
import { useVaultShield } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useI18n } from "@/lib/i18n";

export default function VaultHealthScreen() {
  const { isArabic, t } = useI18n();
  const { health } = useVaultShield({ section: "health" });

  useScreenCaptureGuard(true, "vault-health");

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_health_info")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 44 }}
        contentContainerClassName="w-full max-w-xl self-center gap-4 pt-2"
      >
        <View className="rounded-2xl bg-surface p-5 gap-2">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_vault_health_score")}
            </Text>
            <Badge
              variant={
                health.score >= 80
                  ? "success"
                  : health.score >= 50
                    ? "warning"
                    : "destructive"
              }
            >
              {health.score}%
            </Badge>
          </View>
          <Text className="text-xs text-muted-foreground">
            {t("safe_vault_health_all_good")}
          </Text>
        </View>

        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/40">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_vault_health_total")}
            </Text>
            <Text className="text-sm font-bold text-foreground">
              {health.totalCount}
            </Text>
          </View>
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_vault_health_weak")}
            </Text>
            <Badge variant={health.weakCount > 0 ? "warning" : "success"}>
              {health.weakCount}
            </Badge>
          </View>
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_vault_health_reused")}
            </Text>
            <Badge variant={health.reusedCount > 0 ? "destructive" : "success"}>
              {health.reusedCount}
            </Badge>
          </View>
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_vault_db_title")}
            </Text>
            <Badge variant="success">SQLCipher</Badge>
          </View>
        </View>
      </ScrollView>
    </View>
  );
}
