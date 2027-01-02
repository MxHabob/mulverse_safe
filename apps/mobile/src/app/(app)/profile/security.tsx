import rules from "@safe/schemas/review-rules.json";
import { useQueryClient } from "@tanstack/react-query";
import * as Clipboard from "expo-clipboard";
import * as Crypto from "expo-crypto";
import { useRouter } from "expo-router";
import { useEffect, useState } from "react";
import { Pressable, ScrollView, Share, View } from "react-native";
import QRCode from "react-native-qrcode-svg";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Drawer,
  DrawerContent,
  DrawerFooter,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { useLatestRulesQuery } from "@/hooks/queries";
import { useVaultShield } from "@/hooks/queries/use-vault-shield";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import { clearNotificationGuardAlerts } from "@/lib/security/device-guards";
import { useProfileSettings } from "@/lib/settings/profile-settings";
import {
  isSystemAutofillEnabled,
  requestSystemAutofill,
} from "@/lib/vault/autofill-bridge";
import {
  encodeAccountSecretKey,
  parseOptionalAccountSecretKey,
  parseRecoveryKitJson,
  resolveRecoveryKitForm,
} from "@/lib/vault/recovery-kit";
import type { ExportedVaultRecoveryKit } from "@/lib/vault/vault-crypto";

export default function ProfileSecurityScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const toast = useToast();
  const queryClient = useQueryClient();
  const { isAuthenticated } = useAuth();
  const { settings, updateSetting } = useProfileSettings();
  const { exportRecoveryKit, restoreFromRecoveryKit, isSyncing } =
    useVaultShield();
  const [autofillActive, setAutofillActive] = useState(false);

  const [kitPassword, setKitPassword] = useState("");
  const [kitAsk, setKitAsk] = useState("");
  const [exportedAsk, setExportedAsk] = useState<string | null>(null);
  const [isExportingKit, setIsExportingKit] = useState(false);
  const [exportedKit, setExportedKit] =
    useState<ExportedVaultRecoveryKit | null>(null);
  const [showRestoreForm, setShowRestoreForm] = useState(false);
  const [restoreEnvelope, setRestoreEnvelope] = useState("");
  const [restoreVaultId, setRestoreVaultId] = useState("");
  const [restoreKeyVersion, setRestoreKeyVersion] = useState("1");
  const [restorePassword, setRestorePassword] = useState("");
  const [restoreAsk, setRestoreAsk] = useState("");

  async function handleGenerateAsk() {
    try {
      const randomBytes = await Crypto.getRandomBytesAsync(32);
      const code = await encodeAccountSecretKey(randomBytes);
      setKitAsk(code);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    }
  }

  async function handleExportKit() {
    if (kitPassword.length < 12) {
      toast.error(
        isArabic
          ? "كلمة المرور الرئيسية يجب أن تكون 12 حرفًا على الأقل."
          : "Master password must be at least 12 characters.",
      );
      return;
    }
    let accountSecretKey: Uint8Array | null = null;
    try {
      accountSecretKey = await parseOptionalAccountSecretKey(kitAsk);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
      return;
    }
    const usedAsk = kitAsk.trim() || null;
    setIsExportingKit(true);
    try {
      const kit = await exportRecoveryKit({
        masterPassword: kitPassword,
        accountSecretKey,
      });
      setExportedKit(kit);
      setExportedAsk(usedAsk);
      setKitPassword("");
      setKitAsk("");
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    } finally {
      setIsExportingKit(false);
    }
  }

  function closeExportedKitDrawer() {
    setExportedKit(null);
    setExportedAsk(null);
  }

  function handleRestoreEnvelopeChange(value: string) {
    const parsedKit = parseRecoveryKitJson(value);
    if (parsedKit) {
      setRestoreEnvelope(parsedKit.recoveryEnvelopeB64);
      setRestoreVaultId(parsedKit.vaultId);
      setRestoreKeyVersion(String(parsedKit.keyVersion));
      return;
    }
    setRestoreEnvelope(value);
  }

  async function handleRestoreKit() {
    const resolved = resolveRecoveryKitForm({
      envelope: restoreEnvelope,
      vaultId: restoreVaultId,
      keyVersion: restoreKeyVersion,
    });
    if (!resolved || restorePassword.length < 12) {
      toast.error(
        isArabic
          ? "تحقق من حزمة الاستعادة ومعرّف الخزنة ورقم الإصدار وكلمة المرور."
          : "Check the recovery envelope, vault ID, key version, and password.",
      );
      return;
    }
    let accountSecretKey: Uint8Array | null = null;
    try {
      accountSecretKey = await parseOptionalAccountSecretKey(restoreAsk);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
      return;
    }
    try {
      const outcome = await restoreFromRecoveryKit({
        recoveryEnvelopeB64: resolved.recoveryEnvelopeB64,
        vaultId: resolved.vaultId,
        keyVersion: resolved.keyVersion,
        masterPassword: restorePassword,
        accountSecretKey,
      });
      setRestorePassword("");
      setRestoreAsk("");
      setShowRestoreForm(false);
      toast.success(
        isArabic
          ? `تمت استعادة الخزنة (${outcome.importedCount} عنصر).`
          : `Vault restored (${outcome.importedCount} items).`,
      );
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    }
  }

  const exportedKitJson = exportedKit
    ? JSON.stringify({
        v: 1,
        vaultId: exportedKit.vaultId,
        keyVersion: exportedKit.keyVersion,
        identityMqv1Hex: exportedKit.identityMqv1Hex,
        recoveryEnvelopeB64: exportedKit.recoveryEnvelopeB64,
      })
    : "";

  useScreenCaptureGuard(settings.screenBlock, "profile-security");

  const rulesQuery = useLatestRulesQuery();
  const rulesVersion = rulesQuery.data?.version ?? rules.version;

  useEffect(() => {
    void isSystemAutofillEnabled().then(setAutofillActive);
  }, []);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_security_title")} showBack />
      <ScrollView
        className="flex-1 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: 48, gap: 20 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface p-5 gap-2">
          <View className="flex-row items-center justify-between">
            <Text className="text-lg font-bold text-foreground">
              {t("safe_profile_device_title")}
            </Text>
            <Badge variant="success">MS-PQV v1</Badge>
          </View>
          <Text className="text-sm text-muted-foreground">
            {t("safe_profile_device_desc")}
          </Text>
        </View>

        {/* Vault & Device Security */}
        <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_settings_screen_block")}
            </Text>
            <Switch
              value={settings.screenBlock}
              onValueChange={(v) => updateSetting("screenBlock", v)}
            />
          </View>
        </View>

        {/* Elder Mode & Family Guardian */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <Text className="text-lg font-bold text-foreground">
            {t("safe_elder_mode_title")}
          </Text>
          <View className="flex-row items-center justify-between py-1">
            <Text className="text-base font-medium text-foreground flex-1 pr-3">
              {t("safe_elder_mode_toggle")}
            </Text>
            <Switch
              value={settings.elderMode}
              onValueChange={(v) => updateSetting("elderMode", v)}
            />
          </View>
          <Input
            label={t("safe_elder_guardian_label")}
            value={settings.guardianContact}
            onChangeText={(v) => updateSetting("guardianContact", v)}
            placeholder={t("safe_elder_guardian_placeholder")}
            keyboardType="phone-pad"
            inputDirection="ltr"
          />
        </View>

        {/* System & Keyboard Autofill */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_autofill_title")}
            </Text>
            {autofillActive ? (
              <Badge variant="success">
                {t("safe_shield_autofill_active")}
              </Badge>
            ) : null}
          </View>
          <Button
            variant="secondary"
            size="lg"
            onPress={() => {
              void requestSystemAutofill().then(() =>
                isSystemAutofillEnabled().then(setAutofillActive),
              );
            }}
          >
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_autofill_enable")}
            </Text>
          </Button>
        </View>

        {/* Signed Protection Rules */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_shield_rules_title")}
            </Text>
            <Badge variant="success">v{rulesVersion}</Badge>
          </View>
          <Button
            variant="secondary"
            size="lg"
            disabled={rulesQuery.isFetching}
            onPress={() => void rulesQuery.refetch()}
          >
            <Text className="text-base font-semibold text-foreground">
              {rulesQuery.isFetching
                ? t("safe_shield_rules_syncing")
                : t("safe_shield_rules_sync")}
            </Text>
          </Button>
        </View>

        {/* Emergency Recovery Kit (MQP1) — Authenticated Users Only */}
        {isAuthenticated ? (
          <View className="rounded-2xl bg-surface p-5 gap-3.5">
            <View className="flex-row items-center justify-between gap-2">
              <Text className="text-base font-semibold text-foreground flex-1">
                {isArabic
                  ? "عدة الاستعادة الطارئة (MQP1)"
                  : "Emergency Recovery Kit (MQP1)"}
              </Text>
              <Badge variant="success">MQP1</Badge>
            </View>
            <Text className="text-sm text-muted-foreground">
              {isArabic
                ? "تشفّر مفتاح الخزنة محليًا بكلمة مرور رئيسية (12+ حرفًا) للطباعة أو الاستعادة على جهاز جديد بدون معرفة الخادم."
                : "Encrypts your vault root key locally with a 12+ character master password for printable backup or new-device restore."}
            </Text>
            <Input
              label={isArabic ? "كلمة المرور الرئيسية" : "Master password"}
              placeholder={
                isArabic ? "12 حرفًا على الأقل" : "At least 12 characters"
              }
              secureTextEntry
              value={kitPassword}
              onChangeText={setKitPassword}
            />
            <Input
              label={
                isArabic
                  ? "مفتاح سر الحساب (اختياري — ASK)"
                  : "Account Secret Key (Optional — ASK)"
              }
              placeholder="MSPQV-AK1-..."
              autoCapitalize="none"
              inputDirection="ltr"
              value={kitAsk}
              onChangeText={setKitAsk}
            />
            <Button
              variant="outline"
              size="sm"
              onPress={() => void handleGenerateAsk()}
            >
              <Text className="text-sm font-semibold text-foreground">
                {isArabic
                  ? "توليد مفتاح سر حساب (ASK)"
                  : "Generate Account Secret Key (ASK)"}
              </Text>
            </Button>
            <Button
              variant="secondary"
              size="lg"
              disabled={isExportingKit}
              onPress={() => void handleExportKit()}
            >
              <Text className="text-base font-semibold text-foreground">
                {isExportingKit
                  ? t("common_loading")
                  : isArabic
                    ? "تصدير عدة الاستعادة (QR)"
                    : "Export Recovery Kit (QR)"}
              </Text>
            </Button>
            <Button
              variant="outline"
              size="lg"
              onPress={() => setShowRestoreForm((prev) => !prev)}
            >
              <Text className="text-base font-semibold text-foreground">
                {isArabic ? "استعادة على جهاز جديد" : "Restore on New Device"}
              </Text>
            </Button>
            {showRestoreForm ? (
              <View className="gap-3 pt-2 border-t border-border/30">
                <Input
                  label={
                    isArabic
                      ? "مظروف الاستعادة (Base64 أو JSON الحزمة كاملة)"
                      : "Recovery envelope (Base64 or full kit JSON)"
                  }
                  placeholder="MQP1... / JSON"
                  autoCapitalize="none"
                  inputDirection="ltr"
                  value={restoreEnvelope}
                  onChangeText={handleRestoreEnvelopeChange}
                />
                <Input
                  label={isArabic ? "معرّف الخزنة (UUID)" : "Vault ID (UUID)"}
                  placeholder="00000000-0000-0000-0000-000000000000"
                  autoCapitalize="none"
                  inputDirection="ltr"
                  value={restoreVaultId}
                  onChangeText={setRestoreVaultId}
                />
                <Input
                  label={isArabic ? "إصدار المفتاح" : "Key version"}
                  keyboardType="number-pad"
                  inputDirection="ltr"
                  value={restoreKeyVersion}
                  onChangeText={setRestoreKeyVersion}
                />
                <Input
                  label={isArabic ? "كلمة المرور الرئيسية" : "Master password"}
                  secureTextEntry
                  value={restorePassword}
                  onChangeText={setRestorePassword}
                />
                <Input
                  label={
                    isArabic
                      ? "مفتاح سر الحساب (اختياري — ASK)"
                      : "Account Secret Key (Optional — ASK)"
                  }
                  placeholder="MSPQV-AK1-..."
                  autoCapitalize="none"
                  inputDirection="ltr"
                  value={restoreAsk}
                  onChangeText={setRestoreAsk}
                />
                <Button
                  size="lg"
                  disabled={isSyncing}
                  onPress={() => void handleRestoreKit()}
                >
                  <Text className="text-base font-semibold text-primary-foreground">
                    {isSyncing
                      ? t("common_loading")
                      : isArabic
                        ? "استعادة الخزنة الآن"
                        : "Restore Vault Now"}
                  </Text>
                </Button>
              </View>
            ) : null}
          </View>
        ) : null}

        {/* Digital Legacy (Authenticated Users Only) */}
        {isAuthenticated ? (
          <Pressable
            onPress={() => router.push("/(app)/vault/legacy" as never)}
            className="rounded-2xl bg-surface p-5 flex-row items-center justify-between active:opacity-80"
          >
            <View className="flex-1 gap-1 pe-3">
              <Text className="text-base font-semibold text-foreground">
                {t("safe_legacy_title")}
              </Text>
              <Text className="text-sm text-muted-foreground">
                {t("safe_legacy_manage")}
              </Text>
            </View>
            <Badge variant="secondary">2-of-3</Badge>
          </Pressable>
        ) : null}

        <Button
          variant="secondary"
          size="lg"
          onPress={() => {
            queryClient.clear();
            void clearNotificationGuardAlerts();
            toast.success(t("safe_profile_cache_cleared"));
          }}
        >
          <Text className="text-base font-semibold text-foreground">
            {t("safe_profile_clear_cache")}
          </Text>
        </Button>
      </ScrollView>

      <Drawer visible={exportedKit !== null} onClose={closeExportedKitDrawer}>
        <DrawerContent>
          <DrawerHeader>
            <DrawerTitle>
              {isArabic
                ? "عدة الاستعادة الطارئة (MQP1)"
                : "Emergency Recovery Kit (MQP1)"}
            </DrawerTitle>
          </DrawerHeader>
          <DrawerScrollView>
            {exportedKit ? (
              <View className="gap-4 pb-4">
                {exportedKitJson.length <= 2200 ? (
                  <View className="items-center">
                    <View className="rounded-2xl bg-white p-3">
                      <QRCode value={exportedKitJson} size={180} />
                    </View>
                  </View>
                ) : (
                  <Text className="text-xs text-muted-foreground">
                    {isArabic
                      ? "الحزمة كبيرة على رمز QR واحد؛ استخدم النسخ أو المشاركة أدناه."
                      : "Envelope exceeds a single QR code size; use Copy or Share below."}
                  </Text>
                )}
                <View className="rounded-2xl bg-surface p-3.5 gap-2">
                  <Text className="text-xs font-semibold text-muted-foreground">
                    {isArabic
                      ? "معرّف الخزنة / الإصدار"
                      : "Vault ID / Key Version"}
                  </Text>
                  <Text
                    selectable
                    className="font-mono text-xs text-foreground"
                  >
                    {exportedKit.vaultId} · v{exportedKit.keyVersion}
                  </Text>
                  <Text className="text-xs font-semibold text-muted-foreground mt-1">
                    {isArabic ? "هوية MQV1" : "MQV1 Identity"}
                  </Text>
                  <Text
                    selectable
                    className="font-mono text-xs text-foreground"
                  >
                    {exportedKit.identityMqv1Hex}
                  </Text>
                  <Text className="text-xs font-semibold text-muted-foreground mt-1">
                    {isArabic
                      ? "مظروف الاستعادة (Base64)"
                      : "Recovery Envelope (Base64)"}
                  </Text>
                  <Text
                    selectable
                    className="font-mono text-xs text-foreground"
                  >
                    {exportedKit.recoveryEnvelopeB64}
                  </Text>
                </View>
                <View className="flex-row gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => {
                      void Clipboard.setStringAsync(exportedKitJson).then(() =>
                        toast.success(t("safe_vault_copied")),
                      );
                    }}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {isArabic ? "نسخ الحزمة" : "Copy Kit"}
                    </Text>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => {
                      void Share.share({
                        title: "Mulverse Safe MQP1 Recovery Kit",
                        message: exportedKitJson,
                      }).catch(() => {});
                    }}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {isArabic ? "مشاركة / طباعة" : "Share / Print"}
                    </Text>
                  </Button>
                </View>
                {exportedAsk ? (
                  <View className="rounded-2xl border border-warning/40 bg-warning/10 p-3.5 gap-2">
                    <Text className="text-xs font-semibold text-warning">
                      {isArabic
                        ? "مفتاح سر الحساب (ASK) — احفظه بشكل منفصل"
                        : "Account Secret Key (ASK) — Store Separately"}
                    </Text>
                    <Text className="text-xs text-muted-foreground leading-5">
                      {isArabic
                        ? "هذا المفتاح غير مُضمّن داخل رمز QR أو JSON الحزمة. احفظه في مكان مختلف عن عدة الاستعادة."
                        : "This key is NOT embedded in the QR code or kit JSON. Store it separately from your Recovery Kit."}
                    </Text>
                    <Text
                      selectable
                      className="font-mono text-xs text-foreground"
                    >
                      {exportedAsk}
                    </Text>
                    <Button
                      variant="secondary"
                      size="sm"
                      onPress={() => {
                        void Clipboard.setStringAsync(exportedAsk).then(() =>
                          toast.success(t("safe_vault_copied")),
                        );
                      }}
                    >
                      <Text className="text-sm font-semibold text-foreground">
                        {isArabic ? "نسخ ASK" : "Copy ASK"}
                      </Text>
                    </Button>
                  </View>
                ) : null}
              </View>
            ) : null}
          </DrawerScrollView>
          <DrawerFooter>
            <Button size="lg" onPress={closeExportedKitDrawer}>
              <Text className="text-base font-semibold text-primary-foreground">
                {t("common_close")}
              </Text>
            </Button>
          </DrawerFooter>
        </DrawerContent>
      </Drawer>
    </View>
  );
}
