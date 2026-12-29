import {
  Logo,
  Moon,
  Refresh,
  Sparkles,
  Sun,
} from "@safe/icons/native";
import Constants from "expo-constants";
import { usePathname, useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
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
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import { useColorScheme } from "@/hooks/use-color-scheme";
import { useTheme } from "@/hooks/use-theme";
import { useAuth } from "@/lib/api";
import {
  checkForMobileAppUpdate,
  installMobileUpdate,
  type AvailableRelease,
} from "@/lib/app-updates";
import { useI18n } from "@/lib/i18n";
import { saveThemePreference } from "@/lib/theme-preference";

export function CustomDrawerContent(props: {
  navigation: { closeDrawer: () => void };
}) {
  const insets = useSafeAreaInsets();
  const router = useRouter();
  const pathname = usePathname();
  const theme = useTheme();
  const dark = useColorScheme() === "dark";
  const { isArabic, t } = useI18n();
  const { displayName } = useAuth();
  const toast = useToast();
  const [supportOpen, setSupportOpen] = useState(false);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState(false);
  const [installProgress, setInstallProgress] = useState(0);
  const [availableUpdate, setAvailableUpdate] =
    useState<AvailableRelease | null>(null);

  async function handleCheckUpdates() {
    if (checkingUpdate) return;
    setCheckingUpdate(true);
    try {
      const currentVersion = Constants.expoConfig?.version ?? "0.1.0";
      const result = await checkForMobileAppUpdate(currentVersion);
      if (result.status === "update_available") {
        setAvailableUpdate(result);
      } else if (result.status === "up_to_date") {
        toast.success(`${t("safe_update_up_to_date")} (v${result.currentVersion})`);
      } else {
        toast.info(t("safe_update_none"));
      }
    } catch {
      toast.error(t("common_error"));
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
    } catch {
      toast.error(t("common_error"));
    } finally {
      setInstallingUpdate(false);
    }
  }

  const drawerItems = [
    {
      path: "/(app)/(modal)/about-safe",
      match: "/about-safe",
      label: t("safe_vision_title"),
      icon: Sparkles,
    },
  ];

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <ScrollView
        className="flex-1"
        contentContainerStyle={{
          paddingTop: Math.max(insets.top, 24) + 8,
          paddingBottom: 16,
          paddingHorizontal: 18,
        }}
      >
        {/* Permanent Brand Logo Header */}
        <View className="flex-row items-center gap-3.5 pb-6">
          <View className="h-12 w-12 items-center justify-center rounded-2xl bg-surface">
            <Logo size={30} />
          </View>
          <Text className="text-lg font-bold text-foreground">
            {t("safe_app_name")}
          </Text>
        </View>

        <View className="mt-2 gap-1">
          {drawerItems.map((item) => {
            const active = pathname === item.match;
            const Icon = item.icon;
            return (
              <Pressable
                key={item.path}
                onPress={() => {
                  props.navigation.closeDrawer();
                  router.push(item.path as never);
                }}
                className={`flex-row items-center gap-3 rounded-xl px-3 py-3.5 ${
                  active ? "bg-surface" : "bg-transparent"
                }`}
              >
                <Icon
                  size={20}
                  color={active ? theme.text : theme.textMuted}
                />
                <Text
                  className={`text-sm ${
                    active
                      ? "font-semibold text-foreground"
                      : "text-muted-foreground"
                  }`}
                >
                  {item.label}
                </Text>
              </Pressable>
            );
          })}

          <Pressable
            onPress={() => void handleCheckUpdates()}
            disabled={checkingUpdate}
            className="flex-row items-center gap-3 rounded-xl px-3 py-3.5"
          >
            <Refresh size={20} color={theme.textMuted} />
            <Text className="text-sm text-muted-foreground">
              {checkingUpdate ? t("safe_update_checking") : t("safe_update_check")}
            </Text>
          </Pressable>
        </View>
      </ScrollView>

      {/* Bottom Controls: Circular Theme button on start, Enlarged Avatar on end */}
      <View
        style={{ paddingBottom: Math.max(insets.bottom, 16) }}
        className="flex-row items-center justify-between px-5 pt-2"
      >
        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("safe_nav_theme_toggle")}
          onPress={() => void saveThemePreference(dark ? "light" : "dark")}
          className="h-12 w-12 items-center justify-center rounded-full bg-surface active:opacity-75"
        >
          {dark ? (
            <Sun size={20} color={theme.text} />
          ) : (
            <Moon size={20} color={theme.text} />
          )}
        </Pressable>

        <Pressable
          accessibilityRole="button"
          accessibilityLabel={t("safe_nav_profile")}
          onPress={() => {
            props.navigation.closeDrawer();
            router.navigate("/(app)/profile" as never);
          }}
          className="rounded-full active:opacity-80"
        >
          <Avatar name={displayName} size={56} />
        </Pressable>
      </View>

      <SupportDrawer
        visible={supportOpen}
        onClose={() => setSupportOpen(false)}
      />

      <Dialog
        visible={Boolean(availableUpdate)}
        onClose={() => {
          if (!installingUpdate) setAvailableUpdate(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("safe_update_available_title")}</DialogTitle>
            <DialogDescription>
              {availableUpdate
                ? `v${availableUpdate.currentVersion} → v${availableUpdate.latestVersion}`
                : ""}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button
              variant="secondary"
              disabled={installingUpdate}
              onPress={() => setAvailableUpdate(null)}
            >
              <Text className="text-sm font-semibold text-foreground">
                {t("safe_vision_later")}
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
