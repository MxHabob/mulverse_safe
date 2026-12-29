import {
  Camera,
  Home,
  LockClosed,
  Plus,
  ShieldCheck,
} from "@safe/icons/native";
import { usePathname, useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, View } from "react-native";
import { FloatingTabBar } from "@/components/floating-tab-bar";
import {
  Drawer,
  DrawerContent,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Text } from "@/components/ui/text";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export function SafeBottomTabs() {
  const pathname = usePathname();
  const router = useRouter();
  const theme = useTheme();
  const { t } = useI18n();
  const [quickAddOpen, setQuickAddOpen] = useState(false);

  const activePath =
    pathname === "/shield" || pathname === "/vault" ? pathname : "/";

  const routeMap: Record<string, string> = {
    "/": "/(app)/(tabs)",
    "/shield": "/(app)/(tabs)/shield",
    "/vault": "/(app)/(tabs)/vault",
  };

  const openVaultCreate = (mode: "password" | "totp" | "note") => {
    setQuickAddOpen(false);
    if (mode === "password") {
      router.push("/(app)/create-credential" as never);
      return;
    }
    router.navigate({
      pathname: "/(app)/(tabs)/vault",
      params: { create: mode, ts: String(Date.now()) },
    } as never);
  };

  return (
    <>
      <FloatingTabBar
        activeKey={activePath}
        onSelect={(key) =>
          router.navigate((routeMap[key] ?? "/(app)/(tabs)") as never)
        }
        onAddPress={() => setQuickAddOpen(true)}
        addAccessibilityLabel={t("safe_vault_add_cred")}
        items={[
          {
            key: "/",
            label: t("safe_nav_alerts"),
            icon: (active) => (
              <Home
                size={24}
                color={active ? theme.text : theme.textMuted}
              />
            ),
          },
          {
            key: "/shield",
            label: t("safe_nav_shield"),
            icon: (active) => (
              <ShieldCheck
                size={24}
                color={active ? theme.text : theme.textMuted}
              />
            ),
          },
          {
            key: "/vault",
            label: t("safe_pass_title"),
            icon: (active) => (
              <LockClosed
                size={24}
                color={active ? theme.text : theme.textMuted}
              />
            ),
          },
        ]}
      />

      <Drawer visible={quickAddOpen} onClose={() => setQuickAddOpen(false)}>
        <DrawerContent>
          <DrawerHeader>
            <DrawerTitle>{t("safe_pass_title")}</DrawerTitle>
          </DrawerHeader>
          <DrawerScrollView>
            <View className="gap-2.5 pb-6">
              <Pressable
                onPress={() => openVaultCreate("password")}
                className="flex-row items-center gap-3.5 rounded-2xl bg-surface px-4 py-4 active:opacity-80"
              >
                <LockClosed size={20} color={theme.text} />
                <Text className="text-sm font-semibold text-foreground">
                  {t("safe_vault_add_cred")}
                </Text>
              </Pressable>

              <Pressable
                onPress={() => openVaultCreate("totp")}
                className="flex-row items-center gap-3.5 rounded-2xl bg-surface px-4 py-4 active:opacity-80"
              >
                <Camera size={20} color={theme.text} />
                <Text className="text-sm font-semibold text-foreground">
                  {t("safe_vault_scan_qr")}
                </Text>
              </Pressable>

              <Pressable
                onPress={() => openVaultCreate("note")}
                className="flex-row items-center gap-3.5 rounded-2xl bg-surface px-4 py-4 active:opacity-80"
              >
                <Plus size={20} color={theme.text} />
                <Text className="text-sm font-semibold text-foreground">
                  {t("safe_vault_add_note")}
                </Text>
              </Pressable>
            </View>
          </DrawerScrollView>
        </DrawerContent>
      </Drawer>
    </>
  );
}
