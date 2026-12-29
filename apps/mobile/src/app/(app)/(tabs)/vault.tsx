import {
  ArrowLeft,
  ArrowRight,
  Camera,
  Plus,
  Trash,
} from "@safe/icons/native";
import { useRouter } from "expo-router";
import { Pressable, ScrollView, TextInput, View } from "react-native";
import { Header } from "@/components/header";
import { QrScannerModal } from "@/components/qr-scanner-modal";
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
import { SearchInput } from "@/components/ui/search-input";
import { Text } from "@/components/ui/text";
import { PassHeroCard } from "@/components/vault/pass-hero-card";
import { useVaultShield } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import { generateTotp } from "@/lib/vault/totp";

export default function VaultScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const theme = useTheme();
  const {
    tab,
    setTab,
    openSection,
    counts,
    searchQuery,
    setSearchQuery,
    nowMs,
    scannerOpen,
    openTotpScanner,
    closeScanner,
    handleScannedQr,
    totpItems,
    removeTotp,
    creds,
    isStrongPassword,
    removeCredential,
    notes,
    addingNote,
    setAddingNote,
    noteTitle,
    setNoteTitle,
    noteContent,
    setNoteContent,
    saveNote,
    removeNote,
    health,
    isAuthenticated,
    isSyncing,
    syncCloudVault,
    copyValue,
  } = useVaultShield();

  useScreenCaptureGuard(tab !== "overview", "vault-sensitive");

  const BackIcon = isArabic ? ArrowRight : ArrowLeft;

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_title")} />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 110 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        {/* Mulverse Pass Overview */}
        {tab === "overview" ? (
          <View className="pt-3 gap-4">
            <View className="rounded-2xl bg-surface overflow-hidden">
              <PassHeroCard title={t("safe_pass_title")} />

              <View className="px-2 pb-2 gap-1">
                <Pressable
                  onPress={() => void openSection("passwords")}
                  className="flex-row items-center justify-between rounded-2xl px-4 py-3.5 active:bg-background/60"
                >
                  <Text className="text-sm font-semibold text-foreground">
                    {t("safe_pass_signin_info")}
                  </Text>
                  <Badge variant="secondary">{counts.passwords}</Badge>
                </Pressable>

                <Pressable
                  onPress={() => void openSection("totp")}
                  className="flex-row items-center justify-between rounded-2xl px-4 py-3.5 active:bg-background/60"
                >
                  <Text className="text-sm font-semibold text-foreground">
                    {t("safe_pass_2fa_info")}
                  </Text>
                  <Badge variant="secondary">{counts.totp}</Badge>
                </Pressable>

                <Pressable
                  onPress={() => void openSection("notes")}
                  className="flex-row items-center justify-between rounded-2xl px-4 py-3.5 active:bg-background/60"
                >
                  <Text className="text-sm font-semibold text-foreground">
                    {t("safe_pass_private_info")}
                  </Text>
                  <Badge variant="secondary">{counts.notes}</Badge>
                </Pressable>

                <Pressable
                  onPress={() => void openSection("health")}
                  className="flex-row items-center justify-between rounded-2xl px-4 py-3.5 active:bg-background/60"
                >
                  <Text className="text-sm font-semibold text-foreground">
                    {t("safe_pass_health_info")}
                  </Text>
                  <Badge variant={health.score >= 80 ? "success" : "warning"}>
                    {counts.healthScore}%
                  </Badge>
                </Pressable>
              </View>
            </View>
          </View>
        ) : (
          <View className="gap-3 pt-2">
            {/* Sub-view Back Bar */}
            <Pressable
              onPress={() => setTab("overview")}
              className="flex-row items-center gap-2 self-start py-2"
            >
              <BackIcon size={18} color={theme.text} />
              <Text className="text-sm font-medium text-foreground">
                {t("safe_pass_back")}
              </Text>
            </Pressable>

            {tab !== "health" ? (
              <SearchInput
                value={searchQuery}
                onChangeText={setSearchQuery}
                placeholder={t("safe_vault_search_placeholder")}
              />
            ) : null}

            {/* 1. Passwords */}
            {tab === "passwords" ? (
              <View className="gap-3">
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
              </View>
            ) : null}

            {/* 2. 2FA Codes */}
            {tab === "totp" ? (
              <View className="gap-3">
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
                          <Badge variant="secondary">
                            {otp.remainingSeconds}s
                          </Badge>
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
              </View>
            ) : null}

            {/* 3. Private Info / Notes */}
            {tab === "notes" ? (
              <View className="gap-3">
                <Button
                  variant="secondary"
                  onPress={() => setAddingNote(true)}
                  className="gap-2"
                >
                  <Plus size={18} color={theme.text} />
                  <Text className="text-sm font-semibold text-foreground">
                    {t("safe_vault_add_note")}
                  </Text>
                </Button>

                {notes.length === 0 ? (
                  <Text className="py-10 text-center text-sm text-muted-foreground">
                    {t("safe_vault_notes_empty")}
                  </Text>
                ) : (
                  notes.map((n) => (
                    <Pressable
                      key={n.id}
                      onPress={() => void copyValue(n.content)}
                      className="flex-row items-center justify-between rounded-2xl bg-surface px-4 py-4 active:opacity-80"
                    >
                      <View className="flex-1 gap-1">
                        <Text className="text-sm font-semibold text-foreground">
                          {n.title}
                        </Text>
                        <Text
                          numberOfLines={2}
                          className="text-xs text-muted-foreground"
                        >
                          {n.content}
                        </Text>
                      </View>
                      <Pressable
                        onPress={() => void removeNote(n.id)}
                        className="p-1"
                      >
                        <Trash size={16} color={theme.textMuted} />
                      </Pressable>
                    </Pressable>
                  ))
                )}
              </View>
            ) : null}

            {/* 4. Security Health */}
            {tab === "health" ? (
              <View className="gap-4">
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
                    <Badge
                      variant={health.reusedCount > 0 ? "destructive" : "success"}
                    >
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
              </View>
            ) : null}
          </View>
        )}
      </ScrollView>

      {/* Bottom Sheet: Create Secure Note */}
      <Drawer visible={addingNote} onClose={() => setAddingNote(false)}>
        <DrawerContent>
          <DrawerHeader>
            <DrawerTitle>{t("safe_vault_add_note")}</DrawerTitle>
          </DrawerHeader>
          <DrawerScrollView>
            <View className="gap-3 pb-4">
              <TextInput
                value={noteTitle}
                onChangeText={setNoteTitle}
                placeholder={t("safe_vault_note_title")}
                placeholderTextColor={theme.textMuted}
                className="rounded-xl bg-surface px-3.5 py-3 text-sm text-foreground"
              />
              <TextInput
                multiline
                value={noteContent}
                onChangeText={setNoteContent}
                placeholder={t("safe_vault_note_content")}
                placeholderTextColor={theme.textMuted}
                className="min-h-28 rounded-xl bg-surface px-3.5 py-3 text-sm text-foreground"
                textAlignVertical="top"
              />
            </View>
          </DrawerScrollView>
          <DrawerFooter>
            <Button onPress={() => void saveNote()}>
              <Text className="text-sm font-semibold text-primary-foreground">
                {t("safe_vault_save")}
              </Text>
            </Button>
          </DrawerFooter>
        </DrawerContent>
      </Drawer>

      <QrScannerModal
        visible={scannerOpen}
        onClose={closeScanner}
        onScanned={(raw) => void handleScannedQr(raw)}
      />
    </View>
  );
}
