import { Camera, LockClosed, Logo, Search, ShieldCheck } from "@safe/icons/native";
import { useRouter } from "expo-router";
import { Pressable, ScrollView, TextInput, View } from "react-native";
import { Header } from "@/components/header";
import { QrScannerModal } from "@/components/qr-scanner-modal";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Text } from "@/components/ui/text";
import { useHomeShield } from "@/hooks/queries";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export default function MobileShieldHome() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();
  const router = useRouter();
  const {
    input,
    setInput,
    result,
    remoteVerdict,
    scannerOpen,
    openScanner,
    closeScanner,
    handleScanned,
    inspect,
    reset,
  } = useHomeShield();
  const textAlign = isArabic ? "right" : "left";

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header />

      <ScrollView
        keyboardShouldPersistTaps="handled"
        contentContainerStyle={{ flexGrow: 1, paddingBottom: 110 }}
        contentContainerClassName="px-5 justify-center w-full max-w-xl mx-auto"
      >
        {!result ? (
          <View className="gap-5">
            <View className="items-center gap-3">
              <Logo size={42} />
              <Text
                accessibilityRole="header"
                className="text-2xl font-semibold text-foreground text-center"
              >
                {t("safe_alerts_heading")}
              </Text>
            </View>

            {/* Top Composer Input */}
            <View className="rounded-2xl bg-surface px-4 py-3 gap-3">
              <TextInput
                multiline
                value={input}
                onChangeText={setInput}
                textAlignVertical="top"
                accessibilityLabel={t("safe_alerts_input_label")}
                placeholder={t("safe_alerts_input_placeholder")}
                placeholderTextColor={theme.textMuted}
                className="min-h-24 max-h-48 text-base text-foreground"
                style={{ textAlign }}
              />
              <View className="flex-row items-center justify-between">
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={t("safe_alerts_qr_scan")}
                  onPress={() => void openScanner()}
                  className="h-10 w-10 items-center justify-center rounded-xl"
                >
                  <Camera size={20} color={theme.textSecondary} />
                </Pressable>
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={t("safe_alerts_check_now")}
                  disabled={!input.trim()}
                  onPress={() => inspect(input)}
                  className={`h-10 w-10 items-center justify-center rounded-xl ${
                    input.trim() ? "bg-primary" : "bg-muted"
                  }`}
                >
                  <Search
                    size={18}
                    color={input.trim() ? "#FFFFFF" : theme.textMuted}
                  />
                </Pressable>
              </View>
            </View>

            {/* Quick Access Pills (non-duplicated) */}
            <View className="flex-row flex-wrap items-center justify-center gap-2">
              <Pressable
                onPress={() => router.push("/(app)/(drawer)/(tabs)/vault")}
                className="flex-row items-center gap-2 rounded-xl bg-surface px-4 py-2.5 active:opacity-80"
              >
                <LockClosed size={16} color={theme.textSecondary} />
                <Text className="text-xs font-medium text-foreground">
                  {t("safe_pass_title")}
                </Text>
              </Pressable>

              <Pressable
                onPress={() => router.push("/(app)/(drawer)/(tabs)/shield")}
                className="flex-row items-center gap-2 rounded-xl bg-surface px-4 py-2.5 active:opacity-80"
              >
                <ShieldCheck size={16} color={theme.textSecondary} />
                <Text className="text-xs font-medium text-foreground">
                  {t("safe_home_action_shield")}
                </Text>
              </Pressable>
            </View>
          </View>
        ) : (
          <View className="gap-5 pt-2">
            <View className="flex-row items-center justify-between">
              <Text className="text-lg font-semibold text-foreground">
                {t("safe_scanner_local_result")}
              </Text>
              <Badge
                variant={
                  result.verdict === "high_risk"
                    ? "destructive"
                    : result.verdict === "suspicious"
                      ? "warning"
                      : "success"
                }
              >
                {result.verdict.toUpperCase()}
              </Badge>
            </View>

            <Text className="text-base text-foreground leading-7">
              {result.verdict === "high_risk"
                ? t("safe_alerts_high_risk")
                : result.verdict === "suspicious"
                  ? t("safe_alerts_suspicious")
                  : t("safe_alerts_inconclusive")}
            </Text>

            {remoteVerdict ? (
              <Text className="text-xs text-muted-foreground">
                {t("safe_scanner_risk_score")}: {remoteVerdict.risk_score}/100
              </Text>
            ) : null}

            {result.reasons.length > 0 ? (
              <View className="gap-2 rounded-2xl bg-surface p-4">
                {result.reasons.map((reason, idx) => (
                  <Text key={idx} className="text-sm text-muted-foreground">
                    • {isArabic ? reason[0] : reason[1]}
                  </Text>
                ))}
              </View>
            ) : null}

            <Button variant="secondary" onPress={reset}>
              <Text className="text-sm font-semibold text-foreground">
                {t("safe_alerts_new_check")}
              </Text>
            </Button>
          </View>
        )}
      </ScrollView>

      <QrScannerModal
        visible={scannerOpen}
        onClose={closeScanner}
        onScanned={handleScanned}
      />
    </View>
  );
}
