import React, { useCallback, useEffect, useState } from "react";
import { AppState, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";
import {
  enableCallShield,
  fetchCallShieldStatus,
  fetchInstalledAppsAudit,
  fetchNotificationGuardState,
  openNotificationGuardSettings,
  updateCallShieldRules,
  type CallShieldStatus,
  type InstalledAppAuditItem,
  type NotificationAlertItem,
} from "@/lib/security/device-guards";

export default function SecurityCenterScreen() {
  const { isArabic, t } = useI18n();

  const [callShield, setCallShield] = useState<CallShieldStatus>({
    enabled: false,
    blockedCallsCount: 0,
    lastBlockedNumber: "",
  });
  const [prefixInput, setPrefixInput] = useState("");
  const [blockedPrefixes, setBlockedPrefixes] = useState<string[]>([
    "+882",
    "+881",
  ]);
  const [notifEnabled, setNotifEnabled] = useState(false);
  const [notifAlerts, setNotifAlerts] = useState<NotificationAlertItem[]>([]);
  const [apps, setApps] = useState<InstalledAppAuditItem[]>([]);
  const [scanningApps, setScanningApps] = useState(false);

  const refreshGuards = useCallback(async () => {
    const [callState, notifState] = await Promise.all([
      fetchCallShieldStatus(),
      fetchNotificationGuardState(),
    ]);
    setCallShield(callState);
    setNotifEnabled(notifState.enabled);
    setNotifAlerts(notifState.alerts);
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.all([
      fetchCallShieldStatus(),
      fetchNotificationGuardState(),
    ]).then(([callState, notifState]) => {
      if (!active) return;
      setCallShield(callState);
      setNotifEnabled(notifState.enabled);
      setNotifAlerts(notifState.alerts);
    });
    const sub = AppState.addEventListener("change", (next) => {
      if (next === "active") void refreshGuards();
    });
    return () => {
      active = false;
      sub.remove();
    };
  }, [refreshGuards]);

  async function handleAddPrefix() {
    const clean = prefixInput.trim();
    if (!clean) return;
    const next = Array.from(new Set([...blockedPrefixes, clean]));
    setBlockedPrefixes(next);
    setPrefixInput("");
    await updateCallShieldRules(next, []);
  }

  async function handleScanApps() {
    setScanningApps(true);
    try {
      const list = await fetchInstalledAppsAudit();
      setApps(list);
    } finally {
      setScanningApps(false);
    }
  }

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_center_title")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 48 }}
        contentContainerClassName="w-full max-w-xl self-center gap-5 pt-4"
      >
        {/* Call Shield */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <View className="flex-row items-center justify-between gap-3">
            <Text className="text-lg font-bold text-foreground">
              {t("safe_center_call_shield")}
            </Text>
            <Badge variant={callShield.enabled ? "success" : "secondary"}>
              {callShield.enabled
                ? t("safe_vpn_local_protected")
                : t("safe_vpn_unprotected")}
            </Badge>
          </View>

          <View className="flex-row items-center justify-between">
            <Text className="text-sm text-muted-foreground">
              {t("safe_center_blocked_calls")}
            </Text>
            <Text className="text-lg font-bold text-foreground">
              {callShield.blockedCallsCount}
            </Text>
          </View>

          {!callShield.enabled ? (
            <Button
              size="lg"
              onPress={() => {
                void enableCallShield().then(() => refreshGuards());
              }}
            >
              <Text className="text-base font-semibold text-primary-foreground">
                {t("safe_center_enable_call_shield")}
              </Text>
            </Button>
          ) : null}

          <View className="flex-row items-end gap-2.5">
            <View className="flex-1">
              <Input
                value={prefixInput}
                onChangeText={setPrefixInput}
                placeholder={t("safe_center_block_prefix_placeholder")}
                inputDirection="ltr"
              />
            </View>
            <Button
              size="lg"
              variant="secondary"
              onPress={() => void handleAddPrefix()}
            >
              <Text className="text-base font-semibold text-foreground">
                {t("safe_center_block_prefix_add")}
              </Text>
            </Button>
          </View>

          <View className="flex-row flex-wrap gap-2">
            {blockedPrefixes.map((p) => (
              <Badge key={p} variant="outline">
                {p}
              </Badge>
            ))}
          </View>
        </View>

        {/* Notification Guard */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <View className="flex-row items-center justify-between gap-3">
            <Text className="text-lg font-bold text-foreground">
              {t("safe_center_notif_guard")}
            </Text>
            <Badge variant={notifEnabled ? "success" : "secondary"}>
              {notifEnabled
                ? t("safe_vpn_local_protected")
                : t("safe_vpn_unprotected")}
            </Badge>
          </View>

          {!notifEnabled ? (
            <Button
              size="lg"
              onPress={() => void openNotificationGuardSettings()}
            >
              <Text className="text-base font-semibold text-primary-foreground">
                {t("safe_center_enable_notif_guard")}
              </Text>
            </Button>
          ) : notifAlerts.length === 0 ? (
            <Text className="text-base text-muted-foreground">
              {t("safe_center_notif_empty")}
            </Text>
          ) : (
            <View className="gap-3">
              {notifAlerts.slice(0, 6).map((item) => (
                <View
                  key={item.id}
                  className="rounded-xl bg-background/70 p-4 gap-1.5"
                >
                  <View className="flex-row items-center justify-between gap-2">
                    <Text className="text-base font-semibold text-foreground">
                      {item.title || item.packageName}
                    </Text>
                    <Badge
                      variant={item.suspicious ? "destructive" : "secondary"}
                    >
                      {item.suspicious
                        ? t("safe_result_verdict_high_risk")
                        : t("safe_result_verdict_safe")}
                    </Badge>
                  </View>
                  <Text
                    numberOfLines={2}
                    className="text-sm text-muted-foreground"
                  >
                    {item.text}
                  </Text>
                </View>
              ))}
            </View>
          )}
        </View>

        {/* App Signature Audit */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <Text className="text-lg font-bold text-foreground">
            {t("safe_center_app_audit")}
          </Text>

          <Button
            size="lg"
            variant="secondary"
            disabled={scanningApps}
            onPress={() => void handleScanApps()}
          >
            {scanningApps ? (
              <LoadingIndicator size="sm" />
            ) : (
              <Text className="text-base font-semibold text-foreground">
                {t("safe_center_scan_apps")}
              </Text>
            )}
          </Button>

          {apps.length > 0 ? (
            <View className="gap-2.5">
              {apps.slice(0, 20).map((app) => {
                const perms = Number(app.dangerousPermissions || "0");
                return (
                  <View
                    key={app.packageName}
                    className="flex-row items-center justify-between gap-3 rounded-xl bg-background/70 p-3.5"
                  >
                    <View className="flex-1 gap-0.5">
                      <Text
                        numberOfLines={1}
                        className="text-base font-semibold text-foreground"
                      >
                        {app.name}
                      </Text>
                      <Text
                        numberOfLines={1}
                        className="text-xs text-muted-foreground font-mono"
                      >
                        {app.sha256 ? app.sha256.slice(0, 16) : app.packageName}
                      </Text>
                    </View>
                    <Badge variant={perms >= 3 ? "warning" : "secondary"}>
                      {perms} {t("safe_center_sensitive_perms")}
                    </Badge>
                  </View>
                );
              })}
            </View>
          ) : null}
        </View>
      </ScrollView>
    </View>
  );
}
