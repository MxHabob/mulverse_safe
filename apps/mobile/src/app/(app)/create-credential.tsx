import {
  ArrowLeft,
  ArrowRight,
  Camera,
  Plus,
  Refresh,
  Sparkles,
} from "@safe/icons/native";
import { useQueryClient } from "@tanstack/react-query";
import { useCameraPermissions } from "expo-camera";
import { Image } from "expo-image";
import { LinearGradient } from "expo-linear-gradient";
import { useRouter } from "expo-router";
import React, { useEffect, useMemo, useState } from "react";
import { Modal, Pressable, ScrollView, TextInput, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Header } from "@/components/header";
import { QrScannerModal } from "@/components/qr-scanner-modal";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Drawer,
  DrawerContent,
  DrawerFooter,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Input } from "@/components/ui/input";
import { KeyboardAwareView } from "@/components/ui/keyboard-aware-view";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { queryKeys } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { reviewContent } from "@/lib/local-review";
import {
  detectInstalledApps,
  type DetectedDeviceApp,
} from "@/lib/vault/installed-apps";
import {
  addCredential,
  generateStrongPassword,
  type VaultCredential,
} from "@/lib/vault/vault-store";

export default function CreateCredentialScreen() {
  useScreenCaptureGuard(true, "create-credential");

  const router = useRouter();
  const insets = useSafeAreaInsets();
  const theme = useTheme();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { isArabic, t } = useI18n();
  const [permission, requestPermission] = useCameraPermissions();

  const [service, setService] = useState("");
  const [domain, setDomain] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [scannerOpen, setScannerOpen] = useState(false);

  const [appPickerOpen, setAppPickerOpen] = useState(false);
  const [loadingApps, setLoadingApps] = useState(false);
  const [detectedApps, setDetectedApps] = useState<DetectedDeviceApp[]>([]);
  const [appSearch, setAppSearch] = useState("");

  useEffect(() => {
    void detectInstalledApps().then(setDetectedApps);
  }, []);

  const [generatorOpen, setGeneratorOpen] = useState(false);
  const [withoutSymbols, setWithoutSymbols] = useState(false);
  const [draftPassword, setDraftPassword] = useState("");

  const filteredApps = useMemo(() => {
    const q = appSearch.trim().toLowerCase();
    if (!q) return detectedApps;
    return detectedApps.filter(
      (a) =>
        a.name.toLowerCase().includes(q) || a.domain.toLowerCase().includes(q),
    );
  }, [appSearch, detectedApps]);

  function openDeviceApps() {
    setAppSearch("");
    setAppPickerOpen(true);
    if (detectedApps.length === 0) {
      setLoadingApps(true);
      void detectInstalledApps()
        .then(setDetectedApps)
        .finally(() => setLoadingApps(false));
    }
  }

  async function openServiceScanner() {
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) return;
    }
    setScannerOpen(true);
  }

  function isRiskyVaultDomain(candidate: string): boolean {
    const trimmed = candidate.trim();
    if (!trimmed) return false;
    try {
      const review = reviewContent(trimmed);
      return (
        review.verdict === "high_risk" ||
        review.indicators.some(
          (id) =>
            id === "identity" ||
            id === "brand_impersonation" ||
            id === "blocked_domain",
        )
      );
    } catch {
      return true;
    }
  }

  function handleScannedService(raw: string) {
    setScannerOpen(false);
    try {
      const parsed = new URL(raw.trim());
      const host = parsed.hostname.replace(/^www\./, "");
      if (isRiskyVaultDomain(raw.trim()) || isRiskyVaultDomain(host)) {
        toast.error(t("safe_alerts_high_risk"));
        return;
      }
      const label = host.split(".")[0] || host;
      setDomain(host);
      setService(label.charAt(0).toUpperCase() + label.slice(1));
    } catch {
      const fallback = raw.trim().slice(0, 40);
      if (isRiskyVaultDomain(fallback)) {
        toast.error(t("safe_alerts_high_risk"));
        return;
      }
      setService(fallback);
    }
  }

  async function openPasswordGenerator() {
    const next = await generateStrongPassword(18, !withoutSymbols);
    setDraftPassword(next);
    setGeneratorOpen(true);
  }

  async function regenerateDraft(noSymbols = withoutSymbols) {
    const next = await generateStrongPassword(18, !noSymbols);
    setDraftPassword(next);
  }

  async function handleSave() {
    if (!service.trim() || !username.trim() || !password) return;
    const trimmedDomain = domain.trim();
    const trimmedService = service.trim();
    const domainToCheck =
      trimmedDomain ||
      (!trimmedService.includes(" ") && trimmedService.includes(".")
        ? trimmedService
        : "");
    if (domainToCheck && isRiskyVaultDomain(domainToCheck)) {
      toast.error(t("safe_alerts_high_risk"));
      return;
    }
    const created = await addCredential({
      service: trimmedService,
      domain: trimmedDomain,
      username: username.trim(),
      password,
    });
    queryClient.setQueryData<VaultCredential[]>(
      queryKeys.vault.credentials(),
      (prev = []) => [created, ...prev],
    );
    router.back();
  }

  const BackIcon = isArabic ? ArrowRight : ArrowLeft;

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header showBack title={t("safe_vault_add_cred")} />

      <KeyboardAwareView
        contentContainerStyle={{ flexGrow: 1, paddingBottom: 44 }}
      >
        <View className="px-5 pt-4 gap-5 w-full max-w-xl self-center">
          {/* Service Name + Pick App Button Beside Field */}
          <View className="flex-row items-end gap-2.5">
            <View className="flex-1">
              <Input
                label={t("safe_vault_service")}
                value={service}
                onChangeText={setService}
                placeholder={t("safe_vault_service")}
              />
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={t("safe_vault_pick_device_app")}
              onPress={openDeviceApps}
              className="h-12 w-12 items-center justify-center rounded-xl bg-surface border border-border active:opacity-80"
            >
              <Plus size={20} color={theme.text} />
            </Pressable>
          </View>

          <Input
            label={t("safe_vault_domain")}
            value={domain}
            onChangeText={setDomain}
            placeholder="example.com"
            autoCapitalize="none"
            autoCorrect={false}
            spellCheck={false}
            keyboardType="url"
            inputDirection="ltr"
          />

          <Input
            label={t("safe_vault_username")}
            value={username}
            onChangeText={setUsername}
            placeholder={t("safe_vault_username")}
            autoCapitalize="none"
            autoCorrect={false}
            spellCheck={false}
            autoComplete="off"
            importantForAutofill="no"
            inputDirection="ltr"
          />

          {/* Password + Generate Button Beside Field */}
          <View className="flex-row items-end gap-2.5">
            <View className="flex-1">
              <Input
                label={t("safe_vault_password_field")}
                value={password}
                onChangeText={setPassword}
                placeholder={t("safe_vault_password_field")}
                secureTextEntry
                autoCorrect={false}
                spellCheck={false}
                autoComplete="off"
                importantForAutofill="no"
                inputDirection="ltr"
              />
            </View>
            <Pressable
              accessibilityRole="button"
              accessibilityLabel={t("safe_vault_generate_pw")}
              onPress={() => void openPasswordGenerator()}
              className="h-12 w-12 items-center justify-center rounded-xl bg-surface border border-border active:opacity-80"
            >
              <Sparkles size={20} color={theme.primary} />
            </Pressable>
          </View>

          {/* QR Scan Service Below Fields */}
          <Button
            variant="secondary"
            size="lg"
            className="gap-2.5"
            onPress={() => void openServiceScanner()}
          >
            <Camera size={19} color={theme.text} />
            <Text className="text-base font-semibold text-foreground">
              {t("safe_vault_scan_service")}
            </Text>
          </Button>

          {/* Save Button Last */}
          <Button
            size="lg"
            disabled={!service.trim() || !username.trim() || !password}
            onPress={() => void handleSave()}
          >
            <Text className="text-base font-semibold text-primary-foreground">
              {t("safe_vault_save")}
            </Text>
          </Button>
        </View>
      </KeyboardAwareView>

      {/* Bottom Sheet: Password Generator */}
      <Drawer visible={generatorOpen} onClose={() => setGeneratorOpen(false)}>
        <DrawerContent>
          <DrawerHeader>
            <Text className="w-full text-start text-lg font-bold text-foreground px-2">
              {t("safe_vault_generate_pw")}
            </Text>
          </DrawerHeader>
          <DrawerScrollView>
            <View className="px-2 gap-5 pb-5 pt-2">
              <View className="flex-row items-center justify-between py-2 gap-3">
                <Text
                  selectable
                  className="flex-1 font-mono text-2xl font-bold tracking-wide text-foreground"
                >
                  {draftPassword}
                </Text>
                <Pressable
                  accessibilityRole="button"
                  onPress={() => void regenerateDraft()}
                  className="h-11 w-11 items-center justify-center rounded-xl bg-surface active:opacity-75"
                >
                  <Refresh size={20} color={theme.text} />
                </Pressable>
              </View>

              <Checkbox
                value={withoutSymbols}
                onValueChange={(next) => {
                  setWithoutSymbols(next);
                  void regenerateDraft(next);
                }}
                label={t("safe_vault_no_symbols")}
              />
            </View>
          </DrawerScrollView>
          <DrawerFooter>
            <View className="flex-row gap-3 w-full px-2 pb-1">
              <Button
                variant="secondary"
                size="lg"
                className="flex-1"
                onPress={() => setGeneratorOpen(false)}
              >
                <Text className="text-base font-semibold text-foreground">
                  {t("safe_vault_cancel")}
                </Text>
              </Button>
              <Button
                size="lg"
                className="flex-1"
                onPress={() => {
                  setPassword(draftPassword);
                  setGeneratorOpen(false);
                }}
              >
                <Text className="text-base font-semibold text-primary-foreground">
                  {t("safe_vault_use_password")}
                </Text>
              </Button>
            </View>
          </DrawerFooter>
        </DrawerContent>
      </Drawer>

      {/* Full-Screen Select App Modal */}
      <Modal
        visible={appPickerOpen}
        animationType="slide"
        onRequestClose={() => setAppPickerOpen(false)}
      >
        <View
          className="flex-1 bg-background"
          style={{
            direction: isArabic ? "rtl" : "ltr",
            paddingTop: Math.max(insets.top, 12),
            paddingBottom: Math.max(insets.bottom, 12),
          }}
        >
          <View className="flex-row items-center gap-3.5 px-4 py-3.5">
            <Pressable
              accessibilityRole="button"
              onPress={() => setAppPickerOpen(false)}
              className="h-11 w-11 items-center justify-center rounded-xl bg-surface active:opacity-75"
            >
              <BackIcon size={21} color={theme.text} />
            </Pressable>
            <Text className="text-xl font-semibold text-foreground">
              {t("safe_vault_select_app")}
            </Text>
          </View>

          <ScrollView
            className="flex-1 px-5"
            keyboardShouldPersistTaps="handled"
            contentContainerStyle={{ paddingBottom: 96 }}
          >
            {loadingApps ? (
              <View className="py-16 items-center">
                <LoadingIndicator size="md" />
              </View>
            ) : filteredApps.length === 0 ? (
              <Text className="py-12 text-center text-base text-muted-foreground">
                {t("safe_vault_no_apps_detected")}
              </Text>
            ) : (
              <View className="divide-y divide-border/25">
                {filteredApps.map((app) => (
                  <Pressable
                    key={app.packageName ?? app.domain}
                    onPress={() => {
                      setService(app.name);
                      setDomain(app.domain);
                      setAppPickerOpen(false);
                    }}
                    className="flex-row items-center gap-4 py-4 active:opacity-75"
                  >
                    {app.iconUri ? (
                      <Image
                        source={{ uri: app.iconUri }}
                        style={{ width: 42, height: 42, borderRadius: 10 }}
                      />
                    ) : (
                      <Avatar name={app.name} size="lg" />
                    )}
                    <Text className="text-base font-medium text-foreground flex-1">
                      {app.name}
                    </Text>
                  </Pressable>
                ))}
              </View>
            )}
          </ScrollView>

          {/* Floating Bottom Search Bar (no solid bar background) */}
          <View
            pointerEvents="box-none"
            className="absolute inset-x-0 bottom-0 px-5"
            style={{ paddingBottom: Math.max(insets.bottom, 14) }}
          >
            <LinearGradient
              colors={[
                `${theme.background}00`,
                `${theme.background}CC`,
                theme.background,
              ]}
              locations={[0, 0.45, 1]}
              pointerEvents="none"
              style={{
                position: "absolute",
                left: 0,
                right: 0,
                bottom: 0,
                height: Math.max(insets.bottom, 14) + 76,
              }}
            />
            <View className="h-13 flex-row items-center rounded-xl bg-surface/95 border border-border/50 px-4">
              <TextInput
                value={appSearch}
                onChangeText={setAppSearch}
                placeholder={t("safe_vault_search_placeholder")}
                placeholderTextColor={theme.textMuted}
                autoCorrect={false}
                spellCheck={false}
                className="flex-1 py-3 text-base text-foreground"
                style={{ textAlign: isArabic ? "right" : "left" }}
              />
            </View>
          </View>
        </View>
      </Modal>

      <QrScannerModal
        visible={scannerOpen}
        onClose={() => setScannerOpen(false)}
        onScanned={handleScannedService}
      />
    </View>
  );
}
