import { LockClosed, ShieldCheck } from "@safe/icons/native";
import { useEffect, useState } from "react";
import { Pressable, ScrollView, View } from "react-native";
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
import { Switch } from "@/components/ui/switch";
import { Text } from "@/components/ui/text";
import { VPN_SERVERS, WorldVpnMap, type VpnLocation } from "@/components/vpn/world-vpn-map";
import { useLatestRulesQuery } from "@/hooks/queries";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import {
  isSystemAutofillEnabled,
  requestSystemAutofill,
} from "@/lib/vault/autofill-bridge";

export default function ShieldScreen() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();

  const [connected, setConnected] = useState(false);
  const [selectedServer, setSelectedServer] = useState<VpnLocation>(VPN_SERVERS[0]);
  const [recents, setRecents] = useState<VpnLocation[]>([VPN_SERVERS[1], VPN_SERVERS[4]]);
  const [serverPickerOpen, setServerPickerOpen] = useState(false);

  const [dnsBlocking, setDnsBlocking] = useState(true);
  const [screenShareGuard, setScreenShareGuard] = useState(true);
  const [notificationAnalysis, setNotificationAnalysis] = useState(true);
  const [autofillActive, setAutofillActive] = useState(false);

  const rulesQuery = useLatestRulesQuery();
  const rulesVersion = rulesQuery.data?.version ?? "2026.12.29.1";

  useEffect(() => {
    void isSystemAutofillEnabled().then(setAutofillActive);
  }, []);

  function selectServer(server: VpnLocation) {
    setSelectedServer(server);
    setRecents((prev) => [
      server,
      ...prev.filter((item) => item.code !== server.code),
    ].slice(0, 3));
    setServerPickerOpen(false);
  }

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_shield_title")} />

      <ScrollView
        className="flex-1 px-5 pt-2"
        contentContainerStyle={{ paddingBottom: 110, gap: 16 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        {/* Proton VPN Style Map + Status Overlay */}
        <View className="relative">
          <WorldVpnMap activeLocation={selectedServer} connected={connected} />

          <View
            pointerEvents="none"
            className="absolute inset-x-0 top-4 items-center gap-2"
          >
            <View className="h-9 w-9 items-center justify-center rounded-xl bg-background/80">
              {connected ? (
                <ShieldCheck size={20} color={theme.success} />
              ) : (
                <LockClosed size={20} color={theme.primary} />
              )}
            </View>
            <Text className="text-base font-bold text-foreground">
              {connected ? t("safe_vpn_protected") : t("safe_vpn_unprotected")}
            </Text>
            <View className="rounded-xl bg-background/85 px-3 py-1">
              <Text className="text-xs font-medium text-muted-foreground">
                {isArabic ? selectedServer.nameAr : selectedServer.name} •{" "}
                {selectedServer.ip}
              </Text>
            </View>
          </View>
        </View>

        {/* Connection Card */}
        <View className="rounded-2xl bg-surface p-4 gap-3.5">
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-medium text-muted-foreground">
              {t("safe_vpn_default_conn")}
            </Text>
            <Badge variant={connected ? "success" : "secondary"}>
              {selectedServer.latencyMs} ms
            </Badge>
          </View>

          <Pressable
            onPress={() => setServerPickerOpen(true)}
            className="flex-row items-center justify-between rounded-xl bg-inset px-4 py-3 active:opacity-80"
          >
            <View className="flex-row items-center gap-3">
              <Badge variant="secondary">{selectedServer.code}</Badge>
              <Text className="text-base font-semibold text-foreground">
                {isArabic ? selectedServer.nameAr : selectedServer.name}
              </Text>
            </View>
            <Text className="text-xs font-medium text-primary">
              {t("safe_vpn_select_country")}
            </Text>
          </Pressable>

          <Button
            size="lg"
            variant={connected ? "secondary" : "default"}
            onPress={() => setConnected((v) => !v)}
          >
            <Text
              className={`text-base font-semibold ${
                connected ? "text-foreground" : "text-primary-foreground"
              }`}
            >
              {connected ? t("safe_vpn_disconnect") : t("safe_vpn_connect")}
            </Text>
          </Button>
        </View>

        {/* Recent Servers */}
        <View className="gap-2">
          <Text className="px-1 text-xs font-medium text-muted-foreground">
            {t("safe_vpn_recents")}
          </Text>
          <ScrollView
            horizontal
            showsHorizontalScrollIndicator={false}
            contentContainerStyle={{ gap: 8 }}
          >
            {recents.map((item) => (
              <Pressable
                key={item.code}
                onPress={() => selectServer(item)}
                className="flex-row items-center gap-2 rounded-xl bg-surface px-3.5 py-2.5 active:opacity-80"
              >
                <Badge variant="secondary">{item.code}</Badge>
                <Text className="text-xs font-medium text-foreground">
                  {isArabic ? item.nameAr : item.name}
                </Text>
              </Pressable>
            ))}
          </ScrollView>
        </View>

        {/* Shield Protection Controls */}
        <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_shield_dns_title")}
            </Text>
            <Switch value={dnsBlocking} onValueChange={setDnsBlocking} />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_shield_screen_title")}
            </Text>
            <Switch
              value={screenShareGuard}
              onValueChange={setScreenShareGuard}
            />
          </View>

          <View className="flex-row items-center justify-between py-4">
            <Text className="text-sm font-medium text-foreground">
              {t("safe_shield_notif_title")}
            </Text>
            <Switch
              value={notificationAnalysis}
              onValueChange={setNotificationAnalysis}
            />
          </View>
        </View>

        {/* System & Keyboard Autofill */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-sm font-semibold text-foreground">
              {t("safe_shield_autofill_title")}
            </Text>
            {autofillActive ? (
              <Badge variant="success">{t("safe_shield_autofill_active")}</Badge>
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

        {/* Signed Rules */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Text className="text-sm font-semibold text-foreground">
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
      </ScrollView>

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
              {VPN_SERVERS.map((server) => (
                <Pressable
                  key={server.code}
                  onPress={() => selectServer(server)}
                  className="flex-row items-center justify-between rounded-xl bg-surface px-4 py-3.5 active:opacity-80"
                >
                  <View className="flex-row items-center gap-3">
                    <Badge variant="secondary">{server.code}</Badge>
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
