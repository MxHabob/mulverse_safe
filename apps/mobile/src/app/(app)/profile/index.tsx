import Constants from "expo-constants";
import { useRouter } from "expo-router";
import { useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { SupportDrawer } from "@/components/support-drawer";
import { Avatar } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { NavigationChevron } from "@/components/ui/navigation-chevron";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { useTheme } from "@/hooks/use-theme";
import { useAuth } from "@/lib/api";
import {
  checkForMobileAppUpdate,
  installMobileUpdate,
  type AvailableRelease,
} from "@/lib/app-updates";
import { useI18n } from "@/lib/i18n";

export default function ProfileIndexScreen() {
  const router = useRouter();
  const theme = useTheme();
  const toast = useToast();
  const { isArabic, t } = useI18n();
  const { displayName, isAuthenticated, role, signOut } = useAuth();
  const [supportOpen, setSupportOpen] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [installProgress, setInstallProgress] = useState(0);
  const [availableUpdate, setAvailableUpdate] =
    useState<AvailableRelease | null>(null);

  const appVersion =
    Constants.nativeAppVersion ?? Constants.expoConfig?.version ?? "1.0.0";
  const buildLabel = Constants.nativeBuildVersion
    ? `v${appVersion} (${Constants.nativeBuildVersion})`
    : `v${appVersion}`;

  async function handleCheckUpdates() {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const result = await checkForMobileAppUpdate(appVersion);
      if (result.status === "update_available") {
        setAvailableUpdate(result);
      } else if (result.status === "up_to_date") {
        toast.success(
          `${t("safe_update_up_to_date")} (v${result.currentVersion})`,
        );
      } else {
        toast.info(t("safe_update_none"));
      }
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    } finally {
      setCheckingUpdate(false);
    }
  }

  async function handleInstallUpdate() {
    if (!availableUpdate || installingUpdate) return;
    setInstallingUpdate(true);
    setInstallProgress(0);
    try {
      await installMobileUpdate(availableUpdate, (percent) => {
        setInstallProgress(percent);
      });
      setAvailableUpdate(null);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("common_error"));
    } finally {
      setInstallingUpdate(false);
    }
  }

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header showBack title={t("safe_profile_title")} />

      <ScrollView
        className="flex-1 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: 48, gap: 20 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        {/* Account Card */}
        <View className="flex-row items-center gap-4 rounded-2xl bg-surface p-5">
          <Avatar name={displayName} size="lg" />
          <View className="flex-1 gap-0.5">
            <Text className="text-lg font-bold text-foreground">
              {displayName}
            </Text>
            <Text className="text-sm text-muted-foreground">{role}</Text>
          </View>
          {!isAuthenticated ? (
            <Pressable
              onPress={() => router.push("/(auth)/sign-in")}
              className="rounded-xl bg-foreground px-4 py-2.5 active:opacity-85"
            >
              <Text className="text-sm font-semibold text-background">
                {t("safe_auth_sign_in_title")}
              </Text>
            </Pressable>
          ) : null}
        </View>

        {/* Group 1: Account & Preferences */}
        <View className="gap-2">
          <Text className="px-2 text-sm font-medium text-muted-foreground">
            {t("safe_profile_sec_account")}
          </Text>
          <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
            {isAuthenticated ? (
              <>
                <SettingsRow
                  label={t("safe_profile_account_title")}
                  onPress={() => router.push("/(app)/profile/account")}
                  chevronColor={theme.textMuted}
                />
                <SettingsRow
                  label={t("safe_profile_security_title")}
                  onPress={() => router.push("/(app)/profile/security")}
                  chevronColor={theme.textMuted}
                />
              </>
            ) : null}
            <SettingsRow
              label={t("safe_profile_prefs_title")}
              value={isArabic ? "العربية" : "English"}
              onPress={() => router.push("/(app)/profile/preferences")}
              chevronColor={theme.textMuted}
            />
            <SettingsRow
              label={t("safe_profile_notifications_title")}
              onPress={() =>
                router.push("/(app)/profile/notification-preferences")
              }
              chevronColor={theme.textMuted}
            />
          </View>
        </View>

        {/* Group 2: Help Center & About */}
        <View className="gap-2">
          <Text className="px-2 text-sm font-medium text-muted-foreground">
            {t("safe_profile_sec_help")}
          </Text>
          <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
            <SettingsRow
              label={t("safe_drawer_about_mulverse")}
              onPress={() =>
                router.push({
                  pathname: "/(app)/webviewer",
                  params: {
                    page: "mulverse",
                    url: "https://mulverse.com",
                    title: "Mulverse",
                  },
                } as never)
              }
              chevronColor={theme.textMuted}
            />
            <SettingsRow
              label={t("safe_nav_support")}
              onPress={() => setSupportOpen(true)}
              chevronColor={theme.textMuted}
            />
            <SettingsRow
              label={t("safe_legal_terms")}
              onPress={() =>
                router.push({
                  pathname: "/(app)/webviewer",
                  params: {
                    page: "terms",
                    url: "https://www.mulverse.com/p/safe/terms",
                    title: t("safe_legal_terms"),
                  },
                } as never)
              }
              chevronColor={theme.textMuted}
            />
            <SettingsRow
              label={t("safe_legal_privacy")}
              onPress={() =>
                router.push({
                  pathname: "/(app)/webviewer",
                  params: {
                    page: "privacy",
                    url: "https://www.mulverse.com/p/safe/privacy",
                    title: t("safe_legal_privacy"),
                  },
                } as never)
              }
              chevronColor={theme.textMuted}
            />
          </View>
        </View>

        {/* Group 3: Updates */}
        <View className="gap-2">
          <Text className="px-2 text-sm font-medium text-muted-foreground">
            {t("safe_profile_sec_protection")}
          </Text>
          <View className="rounded-2xl bg-surface px-5">
            <SettingsRow
              label={
                checkingUpdate
                  ? t("safe_update_checking")
                  : t("safe_update_check")
              }
              value={buildLabel}
              onPress={() => void handleCheckUpdates()}
              chevronColor={theme.textMuted}
            />
          </View>
        </View>

        {isAuthenticated ? (
          <Pressable
            onPress={() => {
              signOut();
              router.replace("/(auth)/sign-in");
            }}
            className="items-center rounded-2xl bg-surface py-4 active:opacity-80"
          >
            <Text className="text-base font-semibold text-destructive">
              {t("safe_auth_sign_out")}
            </Text>
          </Pressable>
        ) : null}

        {/* Orbis-style Footer: Version & Company */}
        <View className="items-center pt-2 pb-4 gap-1">
          <Text className="text-xs font-medium text-muted-foreground">
            {t("safe_app_name")} {buildLabel}
          </Text>
          <Text className="text-xs text-muted-foreground/80">
            {t("profile_about_company")}
          </Text>
        </View>
      </ScrollView>

      <SupportDrawer
        visible={supportOpen}
        onClose={() => setSupportOpen(false)}
      />

      <Dialog
        visible={availableUpdate !== null}
        onClose={() => {
          if (!installingUpdate) setAvailableUpdate(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("safe_update_available_title")}</DialogTitle>
            <DialogDescription>
              {availableUpdate ? `v${availableUpdate.latestVersion}` : ""}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="secondary"
              disabled={installingUpdate}
              onPress={() => setAvailableUpdate(null)}
            >
              <Text className="text-sm font-semibold text-foreground">
                {t("common_close")}
              </Text>
            </Button>
            <Button
              disabled={installingUpdate}
              onPress={() => void handleInstallUpdate()}
            >
              <Text className="text-sm font-semibold text-primary-foreground">
                {installingUpdate
                  ? `${t("safe_update_installing")} ${installProgress}%`
                  : t("safe_update_install")}
              </Text>
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </View>
  );
}

function SettingsRow({
  label,
  value,
  onPress,
  chevronColor,
}: {
  label: string;
  value?: string;
  onPress: () => void;
  chevronColor: string;
}) {
  return (
    <Pressable
      onPress={onPress}
      className="flex-row items-center justify-between py-4 active:opacity-75"
    >
      <Text className="text-base font-medium text-foreground flex-1">
        {label}
      </Text>
      <View className="flex-row items-center gap-2">
        {value ? (
          <Text className="text-sm text-muted-foreground">{value}</Text>
        ) : null}
        <NavigationChevron size={16} color={chevronColor} />
      </View>
    </Pressable>
  );
}
