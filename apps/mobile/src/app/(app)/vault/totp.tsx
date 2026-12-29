import { Camera, Trash } from "@safe/icons/native";
import React from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { QrScannerModal } from "@/components/qr-scanner-modal";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { SearchInput } from "@/components/ui/search-input";
import { Text } from "@/components/ui/text";
import { useVaultShield } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import { generateTotp } from "@/lib/vault/totp";

export default function VaultTotpScreen() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();
  const {
    searchQuery,
    setSearchQuery,
    nowMs,
    scannerOpen,
    openTotpScanner,
    closeScanner,
    handleScannedQr,
    totpItems,
    removeTotp,
    copyValue,
  } = useVaultShield({ section: "totp" });

  useScreenCaptureGuard(true, "vault-totp");

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_2fa_info")} showBack />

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

        <Button onPress={() => void openTotpScanner()} className="gap-2">
          <Camera size={18} color="#FFFFFF" />
          <Text className="text-sm font-semibold text-primary-foreground">
            {t("safe_vault_scan_qr")}
          </Text>
        </Button>

        {totpItems.length === 0 ? (
          <Text className="py-10 text-center text-sm text-muted-foreground">
            {t("safe_vault_totp_empty")}
          </Text>
        ) : (
          totpItems.map((item) => {
            const otp = generateTotp(item.secret, {
              digits: item.digits,
              period: item.period,
              timestampMs: nowMs,
            });
            return (
              <Pressable
                key={item.id}
                onPress={() => void copyValue(otp.code)}
                className="flex-row items-center justify-between rounded-2xl bg-surface px-4 py-4 active:opacity-80"
              >
                <View className="flex-1 gap-0.5">
                  <Text className="text-sm font-semibold text-foreground">
                    {item.issuer}
                  </Text>
                  <Text className="text-xs text-muted-foreground">
                    {item.account}
                  </Text>
                </View>
                <View className="flex-row items-center gap-3">
                  <Text className="font-mono text-2xl font-bold text-foreground tracking-widest">
                    {otp.code}
                  </Text>
                  <Badge variant="secondary">{otp.remainingSeconds}s</Badge>
                  <Pressable
                    onPress={() => void removeTotp(item.id)}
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

      <QrScannerModal
        visible={scannerOpen}
        onClose={closeScanner}
        onScanned={(raw) => void handleScannedQr(raw)}
      />
    </View>
  );
}
