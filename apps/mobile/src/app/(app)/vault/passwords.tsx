import { Plus, Trash } from "@safe/icons/native";
import { useRouter } from "expo-router";
import React from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SearchInput } from "@/components/ui/search-input";
import { Text } from "@/components/ui/text";
import { useVaultShield } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export default function VaultPasswordsScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const theme = useTheme();
  const {
    searchQuery,
    setSearchQuery,
    creds,
    isStrongPassword,
    removeCredential,
    isAuthenticated,
    isSyncing,
    syncCloudVault,
    copyValue,
  } = useVaultShield({ section: "passwords" });

  useScreenCaptureGuard(true, "vault-passwords");

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_signin_info")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 44 }}
        contentContainerClassName="w-full max-w-xl self-center gap-3 pt-2"
      >
        <SearchInput
          value={searchQuery}
          onChangeText={setSearchQuery}
          placeholder={t("safe_vault_search_placeholder")}
        />

        <View className="flex-row gap-2">
          <Button
            variant="secondary"
            onPress={() => router.push("/(app)/create-credential" as never)}
            className="flex-1 gap-2"
          >
            <Plus size={18} color={theme.text} />
            <Text className="text-sm font-semibold text-foreground">
              {t("safe_vault_add_cred")}
            </Text>
          </Button>
          {isAuthenticated ? (
            <Button
              variant="secondary"
              disabled={isSyncing}
              onPress={syncCloudVault}
            >
              <Text className="text-xs font-semibold text-foreground">
                {t("safe_vault_sync_btn")}
              </Text>
            </Button>
          ) : null}
        </View>

        {creds.length === 0 ? (
          <Text className="py-10 text-center text-sm text-muted-foreground">
            {t("safe_vault_creds_empty")}
          </Text>
        ) : (
          creds.map((c) => {
            const strong = isStrongPassword(c.password);
            return (
              <Pressable
                key={c.id}
                onPress={() => void copyValue(c.password)}
                className="flex-row items-center justify-between rounded-2xl bg-surface px-4 py-4 active:opacity-80"
              >
                <View className="flex-1 gap-0.5">
                  <Text className="text-sm font-semibold text-foreground">
                    {c.service}
                  </Text>
                  <Text className="text-xs text-muted-foreground">
                    {c.username}
                  </Text>
                </View>
                <View className="flex-row items-center gap-2">
                  <Badge variant={strong ? "success" : "warning"}>
                    {strong
                      ? t("safe_vault_pw_strong")
                      : t("safe_vault_pw_weak")}
                  </Badge>
                  <Pressable
                    onPress={() => void removeCredential(c.id)}
                    className="p-1"
                  >
                    <Trash size={16} color={theme.textMuted} />
                  </Pressable>
                </View>
              </Pressable>
            );
          })
        )}
      </ScrollView>
    </View>
  );
}
