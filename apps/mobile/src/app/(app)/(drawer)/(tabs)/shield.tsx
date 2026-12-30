import { LockClosed } from "@safe/icons/native";
import { useEffect, useState } from "react";
import { Pressable, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Drawer,
  DrawerContent,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Text } from "@/components/ui/text";
import {
  countryFlag,
  VPN_SERVERS,
  WorldVpnMap,
  type VpnLocation,
} from "@/components/vpn/world-vpn-map";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export default function VpnScreen() {
  const { isArabic, t } = useI18n();
  const insets = useSafeAreaInsets();
  const theme = useTheme();

  const [networkLocation, setNetworkLocation] = useState<VpnLocation>({
    code: "YE",
    name: "Yemen",
    nameAr: "اليمن",
    ip: "—",
    latencyMs: 38,
  });
  const [selectedServer, setSelectedServer] = useState<VpnLocation | null>(
    null,
  );
  const [serverPickerOpen, setServerPickerOpen] = useState(false);

  useEffect(() => {
    let active = true;
    async function resolveNetworkLocation() {
      try {
        const res = await fetch("https://ipwho.is/");
        if (res.ok) {
          const data = (await res.json()) as {
            success?: boolean;
            country?: string;
            country_code?: string;
            ip?: string;
          };
          if (active && data?.success && data.country_code && data.ip) {
            const code = data.country_code.toUpperCase();
            const matched = VPN_SERVERS.find((s) => s.code === code);
            const resolved: VpnLocation = {
              code,
              name: data.country ?? code,
              nameAr: matched?.nameAr ?? data.country ?? code,
              ip: data.ip,
              latencyMs: matched?.latencyMs ?? 35,
            };
            setNetworkLocation(resolved);
            return;
          }
        }
      } catch {
        // Try fallback provider
      }

      try {
        const res = await fetch("https://ipapi.co/json/");
        if (res.ok) {
          const data = (await res.json()) as {
            country_name?: string;
            country_code?: string;
            ip?: string;
          };
          if (active && data?.country_code && data.ip) {
            const code = data.country_code.toUpperCase();
            const matched = VPN_SERVERS.find((s) => s.code === code);
            const resolved: VpnLocation = {
              code,
              name: data.country_name ?? code,
              nameAr: matched?.nameAr ?? data.country_name ?? code,
              ip: data.ip,
              latencyMs: matched?.latencyMs ?? 35,
            };
            setNetworkLocation(resolved);
          }
        }
      } catch {
        // Offline
      }
    }
    void resolveNetworkLocation();
    return () => {
      active = false;
    };
  }, []);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      {/* Full-bleed Top Map showing current network location */}
      <View className="flex-1 relative">
        <WorldVpnMap activeLocation={networkLocation} connected={false} />

        {/* Floating Transparent Header */}
        <View className="absolute inset-x-0 top-0 z-20">
          <Header />
        </View>

        {/* Status Overlay above Header gradient */}
        <View
          pointerEvents="none"
          style={{ paddingTop: Math.max(insets.top, 14) + 12 }}
          className="absolute inset-x-0 top-0 z-50 items-center gap-1.5"
        >
          <LockClosed size={26} color={theme.primary} />
          <Text className="text-lg font-bold text-foreground">
            {t("safe_vpn_unprotected")}
          </Text>
          <View className="rounded-xl bg-surface/90 px-3.5 py-1.5">
            <Text className="text-xs font-medium text-foreground">
              {countryFlag(networkLocation.code)}{" "}
              {isArabic ? networkLocation.nameAr : networkLocation.name}
              {networkLocation.ip !== "—" ? ` • ${networkLocation.ip}` : ""}
            </Text>
          </View>
        </View>
      </View>

      {/* Bottom Controls (Proton VPN Style, compact so map stays large) */}
      <View
        className="px-5 pt-1 gap-2 w-full max-w-xl self-center"
        style={{ paddingBottom: Math.max(insets.bottom, 8) + 72 }}
      >
        <Text className="px-1 text-sm font-medium text-foreground">
          {t("safe_vpn_default_conn")}
        </Text>

        <View className="rounded-2xl bg-surface p-3.5 gap-3">
          <Pressable
            onPress={() => setServerPickerOpen(true)}
            className="flex-row items-center gap-3 py-1 active:opacity-80"
          >
            <Text className="text-xl">
              {selectedServer ? countryFlag(selectedServer.code) : "⚡"}
            </Text>
            <Text className="text-base font-semibold text-foreground">
              {selectedServer
                ? isArabic
                  ? selectedServer.nameAr
                  : selectedServer.name
                : t("safe_vpn_fastest")}
            </Text>
          </Pressable>

          <Button size="lg" variant="secondary" disabled onPress={() => {}}>
            <Text className="text-base font-semibold text-muted-foreground">
              {t("safe_vpn_soon")}
            </Text>
          </Button>
        </View>
      </View>

      {/* Country / Server Picker Sheet */}
      <Drawer
        visible={serverPickerOpen}
        onClose={() => setServerPickerOpen(false)}
      >
        <DrawerContent>
          <DrawerHeader>
            <DrawerTitle>{t("safe_vpn_select_country")}</DrawerTitle>
          </DrawerHeader>
          <DrawerScrollView>
            <View className="gap-1.5 pb-6">
              <Pressable
                onPress={() => {
                  setSelectedServer(null);
                  setServerPickerOpen(false);
                }}
                className="flex-row items-center justify-between rounded-xl bg-surface px-4 py-3.5 active:opacity-80"
              >
                <View className="flex-row items-center gap-3">
                  <Text className="text-xl">⚡</Text>
                  <Text className="text-base font-medium text-foreground">
                    {t("safe_vpn_fastest")}
                  </Text>
                </View>
              </Pressable>
              {VPN_SERVERS.map((server) => (
                <Pressable
                  key={server.code}
                  onPress={() => {
                    setSelectedServer(server);
                    setServerPickerOpen(false);
                  }}
                  className="flex-row items-center justify-between rounded-xl bg-surface px-4 py-3.5 active:opacity-80"
                >
                  <View className="flex-row items-center gap-3">
                    <Text className="text-xl">{countryFlag(server.code)}</Text>
                    <Text className="text-base font-medium text-foreground">
                      {isArabic ? server.nameAr : server.name}
                    </Text>
                  </View>
                  <Text className="text-xs text-muted-foreground">
                    {server.latencyMs} ms
                  </Text>
                </Pressable>
              ))}
            </View>
          </DrawerScrollView>
        </DrawerContent>
      </Drawer>
    </View>
  );
}
