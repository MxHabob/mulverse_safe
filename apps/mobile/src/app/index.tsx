import {
  Camera,
  GlobeAlt,
  LockClosed,
  Moon,
  Search,
  ShieldCheck,
  Sun,
  XMark,
} from "@safe/icons/native";
import { CameraView, useCameraPermissions } from "expo-camera";
import { StatusBar } from "expo-status-bar";
import { useEffect, useRef, useState } from "react";
import {
  Keyboard,
  Modal,
  Pressable,
  ScrollView,
  TextInput,
  View,
} from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";
import { Button } from "@/components/ui/button";
import { Text } from "@/components/ui/text";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import { reviewContent } from "@/lib/local-review";
import {
  applyThemePreference,
  loadThemePreference,
  saveThemePreference,
} from "@/lib/theme-preference";

export default function MobileShieldHome() {
  const { isArabic: ar, setLocale } = useI18n();
  const copy = (arabic: string, english: string) => (ar ? arabic : english);
  const theme = useTheme();
  const dark = useColorScheme() === "dark";
  const [permission, requestPermission] = useCameraPermissions();
  const [scanner, setScanner] = useState(false);
  const [cameraError, setCameraError] = useState(false);
  const [input, setInput] = useState("");
  const [result, setResult] = useState<ReturnType<typeof reviewContent>>();
  const scanning = useRef(false);
  const textAlign = ar ? "right" : "left";

  useEffect(() => {
    void loadThemePreference().then(applyThemePreference);
  }, []);

  function inspect(value: string) {
    Keyboard.dismiss();
    if (!value.trim() || value.length > 8192) return;
    setResult(reviewContent(value));
  }
  function closeScanner() {
    scanning.current = false;
    setScanner(false);
  }
  async function scan() {
    setCameraError(false);
    try {
      if (!permission?.granted && !(await requestPermission()).granted) {
        setCameraError(true);
        return;
      }
      scanning.current = true;
      setScanner(true);
    } catch {
      setCameraError(true);
    }
  }

  const reset = () => {
    setResult(undefined);
    setInput("");
    setCameraError(false);
  };

  return (
    <SafeAreaView
      className="flex-1 bg-background"
      style={{ direction: ar ? "rtl" : "ltr" }}
    >
      <StatusBar style={dark ? "light" : "dark"} />
      <View className="flex-row items-center justify-between px-5 py-3 border-b border-border">
        <View className="flex-row items-center gap-2">
          <ShieldCheck size={31} color={theme.primaryLight} strokeWidth={2} />
          <Text
            className="text-lg font-bold"
            style={{ writingDirection: "ltr" }}
          >
            Mulverse{" "}
            <Text className="font-bold text-lg text-brand-text">Safe</Text>
          </Text>
        </View>
        <View className="flex-row items-center">
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={copy("تبديل المظهر", "Toggle theme")}
            className="h-12 w-12 items-center justify-center"
            onPress={() => saveThemePreference(dark ? "light" : "dark")}
          >
            {dark ? (
              <Sun size={21} color={theme.text} />
            ) : (
              <Moon size={21} color={theme.text} />
            )}
          </Pressable>
          <Pressable
            accessibilityRole="button"
            className="h-12 min-w-12 items-center justify-center"
            onPress={() => setLocale(ar ? "en" : "ar")}
          >
            <Text className="text-sm font-semibold">{ar ? "EN" : "عربي"}</Text>
          </Pressable>
        </View>
      </View>
      <ScrollView
        keyboardShouldPersistTaps="handled"
        contentContainerClassName="px-5 py-8 gap-5 w-full max-w-xl mx-auto"
      >
        {!result ? (
          <>
            <View className="gap-2">
              <Text
                accessibilityRole="header"
                className="text-[26px] leading-[40px] font-bold"
                style={{ textAlign }}
              >
                {copy("افحص رسالة أو رابطًا", "Check a message or link")}
              </Text>
              <Text
                className="text-muted-foreground leading-6"
                style={{ textAlign }}
              >
                {copy(
                  "ابحث عن مؤشرات الاحتيال قبل الرد أو فتح الرابط.",
                  "Look for signs of fraud before replying or opening a link.",
                )}
              </Text>
            </View>
            <View className="rounded-xl border border-border bg-surface p-4 gap-4">
              <TextInput
                multiline
                value={input}
                onChangeText={setInput}
                textAlignVertical="top"
                autoCapitalize="none"
                autoCorrect={false}
                spellCheck={false}
                accessibilityLabel={copy(
                  "الرسالة أو الرابط",
                  "Message or link",
                )}
                placeholder={copy(
                  "الصق الرسالة أو الرابط هنا…",
                  "Paste a message or link here…",
                )}
                placeholderTextColor={theme.textMuted}
                className="min-h-40 px-4 py-3 rounded-lg border border-input bg-background text-foreground text-base font-sans"
                style={{
                  textAlign,
                  writingDirection: "auto",
                  fontFamily: "IBMPlexSansArabic_400Regular",
                }}
              />
              {input.length > 8192 && (
                <Text
                  accessibilityRole="alert"
                  className="text-error"
                  style={{ textAlign }}
                >
                  {copy(
                    "النص طويل. افحص ما يصل إلى 8192 حرفًا في كل مرة.",
                    "Check up to 8,192 characters at a time.",
                  )}
                </Text>
              )}
              <Button
                title={copy("افحص الآن", "Check now")}
                fullWidth
                style={{ minHeight: 48 }}
                icon={<Search size={20} color={theme.primaryForeground} />}
                disabled={!input.trim() || input.length > 8192}
                onPress={() => inspect(input)}
              />
            </View>
            <Pressable
              accessibilityRole="button"
              onPress={scan}
              className="flex-row gap-3 items-center border border-border rounded-xl p-4 bg-card active:bg-muted"
            >
              <View className="bg-brand-tint p-3 rounded-lg">
                <Camera color={theme.primaryLight} size={24} />
              </View>
              <View className="flex-1 gap-1">
                <Text className="font-semibold" style={{ textAlign }}>
                  {copy("امسح رمز QR", "Scan QR code")}
                </Text>
                <Text variant="caption" style={{ textAlign }}>
                  {copy(
                    "اعرض محتواه دون فتحه تلقائيًا.",
                    "Preview the content without opening it.",
                  )}
                </Text>
              </View>
            </Pressable>
            {cameraError && (
              <Text
                accessibilityRole="alert"
                className="text-error"
                style={{ textAlign }}
              >
                {copy(
                  "تعذّر تشغيل الكاميرا. راجع الإذن أو الصق الرابط يدويًا.",
                  "Camera unavailable. Check permissions or paste the link manually.",
                )}
              </Text>
            )}
          </>
        ) : (
          <>
            <View accessibilityLiveRegion="polite" className="gap-3">
              <Text variant="caption" style={{ textAlign }}>
                {copy("نتيجة الفحص المحلي", "Local check result")}
              </Text>
              <Text
                accessibilityRole="header"
                className="text-2xl leading-10 font-bold"
                style={{ textAlign }}
              >
                {result.asksForSecret
                  ? copy(
                      "لا تشارك بياناتك السرية",
                      "Keep your credentials private",
                    )
                  : result.action === "do_not_proceed"
                    ? copy("خطر مرتفع، لا تتابع", "High risk. Do not proceed.")
                    : result.reasons.length
                      ? copy("انتبه قبل المتابعة", "Check before continuing")
                      : copy(
                          "لم نتمكن من تأكيد السلامة",
                          "Safety could not be confirmed",
                        )}
              </Text>
              <View className="border border-border bg-surface rounded-xl p-4 gap-3">
                {result.hosts.map((host) => (
                  <View key={host} className="flex-row gap-2 items-center">
                    <GlobeAlt color={theme.textMuted} size={18} />
                    <Text
                      selectable
                      className="flex-1 font-mono text-sm"
                      style={{ writingDirection: "ltr" }}
                    >
                      {host}
                    </Text>
                  </View>
                ))}
                <Text
                  selectable
                  style={{ textAlign, writingDirection: "auto" }}
                >
                  {input}
                </Text>
              </View>
              {result.reasons.map((reason) => (
                <Text
                  key={reason[1]}
                  style={{ textAlign }}
                  className="text-warning leading-6"
                >
                  {reason[ar ? 0 : 1]}
                </Text>
              ))}
              <Text className="leading-6" style={{ textAlign }}>
                {copy(
                  "تحقّق من هوية المرسل عبر وسيلة تعرفها. افتح التطبيق الرسمي بنفسك.",
                  "Verify the sender through a trusted channel. Open the official app yourself.",
                )}
              </Text>
            </View>
            <Button
              title={copy("فحص جديد", "New check")}
              onPress={reset}
              fullWidth
              style={{ minHeight: 48 }}
            />
          </>
        )}
        <View className="flex-row gap-2 items-start">
          <LockClosed color={theme.textMuted} size={17} />
          <Text
            className="flex-1 text-sm leading-6 text-muted-foreground"
            style={{ textAlign }}
          >
            {copy(
              "فحص أولي على جهازك. يبقى المحتوى على الهاتف، ولا يشمل الفحص سمعة المواقع المباشرة.",
              "This preliminary check stays on your device. Live site reputation is not included.",
            )}
          </Text>
        </View>
      </ScrollView>
      <Modal
        visible={scanner}
        animationType="slide"
        onRequestClose={closeScanner}
      >
        {scanner && (
          <SafeAreaView className="flex-1 bg-background">
            <View className="flex-row items-center justify-between px-5 py-3">
              <Text variant="subheading">
                {copy(
                  "وجّه الكاميرا نحو رمز QR",
                  "Point your camera at a QR code",
                )}
              </Text>
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={copy("إغلاق", "Close")}
                className="p-3"
                onPress={closeScanner}
              >
                <XMark size={22} color={theme.text} />
              </Pressable>
            </View>
            <CameraView
              style={{ flex: 1 }}
              facing="back"
              barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
              onMountError={() => {
                closeScanner();
                setCameraError(true);
              }}
              onBarcodeScanned={({ data }) => {
                if (!scanning.current || !data.trim()) return;
                scanning.current = false;
                setScanner(false);
                setInput(data);
                inspect(data);
              }}
            />
          </SafeAreaView>
        )}
      </Modal>
    </SafeAreaView>
  );
}
