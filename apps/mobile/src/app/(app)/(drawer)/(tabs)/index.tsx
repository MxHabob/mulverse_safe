import {
  Camera,
  GlobeAlt,
  LockClosed,
  Logo,
  Search,
  ShieldCheck,
} from "@safe/icons/native";
import { useRouter } from "expo-router";
import { useEffect, useState } from "react";
import { AppState, Pressable, TextInput, View } from "react-native";
import { KeyboardAwareScrollView } from "react-native-keyboard-controller";
import { Header } from "@/components/header";
import { QrScannerModal } from "@/components/qr-scanner-modal";
import { Text } from "@/components/ui/text";
import { useHomeShield } from "@/hooks/queries";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import { useProfileSettings } from "@/lib/settings/profile-settings";
import {
  isSystemAutofillEnabled,
  requestSystemAutofill,
} from "@/lib/vault/autofill-bridge";

export default function MobileShieldHome() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();
  const router = useRouter();
  const { settings } = useProfileSettings();
  const elderMode = settings.elderMode;
  const [autofillEnabled, setAutofillEnabled] = useState(false);

  useEffect(() => {
    let active = true;
    const refreshAutofill = () => {
      void isSystemAutofillEnabled().then((enabled) => {
        if (active) setAutofillEnabled(enabled);
      });
    };
    refreshAutofill();

    const appSub = AppState.addEventListener("change", (next) => {
      if (next === "active") refreshAutofill();
    });
    return () => {
      active = false;
      appSub.remove();
    };
  }, []);

  const {
    input,
    setInput,
    scannerOpen,
    openScanner,
    closeScanner,
    handleScanned,
    inspect,
  } = useHomeShield();
  const textAlign = isArabic ? "right" : "left";

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header />

      <KeyboardAwareScrollView
        bottomOffset={24}
        keyboardShouldPersistTaps="handled"
        showsVerticalScrollIndicator={false}
        contentContainerStyle={{ flexGrow: 1, paddingBottom: 110 }}
        contentContainerClassName="px-5 justify-center w-full max-w-xl mx-auto"
      >
        <View className="gap-5">
          <View className="items-center gap-3">
            <Logo size={elderMode ? 52 : 42} />
            <Text
              accessibilityRole="header"
              className={`font-semibold text-foreground text-center ${
                elderMode ? "text-3xl leading-10" : "text-2xl"
              }`}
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
              className={`min-h-24 max-h-40 text-foreground ${
                elderMode ? "text-xl leading-8" : "text-base"
              }`}
              style={{ textAlign }}
            />
            <View className="flex-row items-center justify-between">
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={t("safe_alerts_qr_scan")}
                onPress={() => void openScanner()}
                className="h-11 w-11 items-center justify-center rounded-xl"
              >
                <Camera
                  size={elderMode ? 24 : 20}
                  color={theme.textSecondary}
                />
              </Pressable>
              {elderMode ? (
                <Pressable
                  accessibilityRole="button"
                  accessibilityLabel={t("safe_alerts_check_now")}
                  disabled={!input.trim()}
                  onPress={() => inspect(input)}
                  className={`flex-row items-center gap-2 rounded-xl px-5 py-3 ${
                    input.trim() ? "bg-primary" : "bg-muted"
                  }`}
                >
                  <Search
                    size={20}
                    color={input.trim() ? "#FFFFFF" : theme.textMuted}
                  />
                  <Text
                    className={`text-base font-bold ${
                      input.trim() ? "text-white" : "text-muted-foreground"
                    }`}
                  >
                    {t("safe_alerts_check_now")}
                  </Text>
                </Pressable>
              ) : (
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
              )}
            </View>
          </View>

          {/* Quick Access Pills (hidden in simplified Elder Mode) */}
          {!elderMode ? (
            <View className="flex-row flex-wrap items-center justify-center gap-2">
              <Pressable
                onPress={() => router.push("/(app)/webviewer" as never)}
                className="flex-row items-center gap-2 rounded-xl bg-surface px-4 py-2.5 active:opacity-80"
              >
                <GlobeAlt size={16} color={theme.textSecondary} />
                <Text className="text-xs font-medium text-foreground">
                  {t("safe_home_protected_browser")}
                </Text>
              </Pressable>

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
          ) : null}

          {/* Standalone Autofill Prompt (hidden once enabled) */}
          {!autofillEnabled ? (
            <Pressable
              onPress={() => void requestSystemAutofill()}
              className="self-center flex-row items-center gap-2 rounded-full border border-primary/35 bg-primary/10 px-4 py-2 active:opacity-80"
            >
              <ShieldCheck size={15} color={theme.primary} />
              <Text className="text-xs font-semibold text-primary">
                {t("safe_home_enable_autofill")}
              </Text>
            </Pressable>
          ) : null}
        </View>
      </KeyboardAwareScrollView>

      <QrScannerModal
        visible={scannerOpen}
        onClose={closeScanner}
        onScanned={handleScanned}
      />
    </View>
  );
}
