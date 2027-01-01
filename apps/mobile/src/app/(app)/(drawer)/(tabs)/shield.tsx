import { LockClosed, ShieldCheck } from "@safe/icons/native";
import * as Localization from "expo-localization";
import { useEffect, useState } from "react";
import { AppState, Platform, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Header } from "@/components/header";
import { Button } from "@/components/ui/button";
import { Text } from "@/components/ui/text";
import {
  countryFlag,
  WorldVpnMap,
  type VpnLocation,
} from "@/components/vpn/world-vpn-map";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import {
  getLocalVpnStatus,
  startLocalVpn,
  stopLocalVpn,
  type LocalVpnStatus,
} from "@/lib/vpn/local-vpn";

function resolveRegionName(
  code: string,
  locale: "ar" | "en",
  fallback?: string,
) {
  try {
    const dn = new Intl.DisplayNames([locale], { type: "region" });
    return dn.of(code) || fallback || code;
  } catch {
    return fallback || code;
  }
}

function getDeviceRegionFallback(): VpnLocation | null {
  try {
    const code = Localization.getLocales()[0]?.regionCode?.toUpperCase();
    if (!code || code.length !== 2) return null;
    return {
      code,
      name: resolveRegionName(code, "en"),
      nameAr: resolveRegionName(code, "ar"),
      ip: "—",
      latencyMs: 0,
    };
  } catch {
    return null;
  }
}

async function fetchJsonWithTimeout(url: string, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) return null;
    return (await res.json()) as Record<string, unknown>;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function detectLiveGeoLocation(): Promise<VpnLocation | null> {
  const providers = [
    async () => {
      const data = await fetchJsonWithTimeout("https://ipwho.is/");
      if (
        data?.success &&
        typeof data.country_code === "string" &&
        typeof data.ip === "string"
      ) {
        return {
          code: data.country_code.toUpperCase(),
          name: typeof data.country === "string" ? data.country : undefined,
          ip: data.ip,
        };
      }
      return null;
    },
    async () => {
      const data = await fetchJsonWithTimeout("https://api.ip.sb/geoip");
      if (
        typeof data?.country_code === "string" &&
        typeof data?.ip === "string"
      ) {
        return {
          code: data.country_code.toUpperCase(),
          name: typeof data.country === "string" ? data.country : undefined,
          ip: data.ip,
        };
      }
      return null;
    },
    async () => {
      const data = await fetchJsonWithTimeout(
        "https://get.geojs.io/v1/ip/geo.json",
      );
      if (
        typeof data?.country_code === "string" &&
        typeof data?.ip === "string"
      ) {
        return {
          code: data.country_code.toUpperCase(),
          name: typeof data.country === "string" ? data.country : undefined,
          ip: data.ip,
        };
      }
      return null;
    },
    async () => {
      const data = await fetchJsonWithTimeout("https://ipapi.co/json/");
      if (
        typeof data?.country_code === "string" &&
        typeof data?.ip === "string"
      ) {
        return {
          code: data.country_code.toUpperCase(),
          name:
            typeof data.country_name === "string"
              ? data.country_name
              : undefined,
          ip: data.ip,
        };
      }
      return null;
    },
  ];

  for (const probe of providers) {
    const found = await probe();
    if (found) {
      return {
        code: found.code,
        name: resolveRegionName(found.code, "en", found.name),
        nameAr: resolveRegionName(found.code, "ar", found.name),
        ip: found.ip,
        latencyMs: 0,
      };
    }
  }
  return null;
}

let cachedNetworkLocation: VpnLocation | null = null;

export default function VpnScreen() {
  const { isArabic, t } = useI18n();
  const insets = useSafeAreaInsets();
  const theme = useTheme();
  const isAndroid = Platform.OS === "android";

  const [networkLocation, setNetworkLocation] = useState<VpnLocation | null>(
    () => cachedNetworkLocation ?? getDeviceRegionFallback(),
  );
  const [vpnStatus, setVpnStatus] = useState<LocalVpnStatus>({
    running: false,
    inspectedCount: 0,
    blockedCount: 0,
    lastBlockedDomain: "",
  });
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let active = true;
    const resolveNetworkLocation = async () => {
      const live = await detectLiveGeoLocation();
      if (active && live) {
        cachedNetworkLocation = live;
        setNetworkLocation(live);
      }
    };

    const syncVpn = () => {
      void getLocalVpnStatus().then((s) => {
        if (active) setVpnStatus(s);
      });
    };

    void resolveNetworkLocation();
    syncVpn();

    const timer = setInterval(syncVpn, 2500);
    const appSub = AppState.addEventListener("change", (next) => {
      if (next === "active") {
        syncVpn();
        void resolveNetworkLocation();
      }
    });
    return () => {
      active = false;
      clearInterval(timer);
      appSub.remove();
    };
  }, []);

  async function toggleLocalShield() {
    setBusy(true);
    try {
      if (vpnStatus.running) {
        await stopLocalVpn();
      } else {
        await startLocalVpn();
      }
      const next = await getLocalVpnStatus();
      setVpnStatus(next);
    } finally {
      setBusy(false);
    }
  }

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      {/* Full-bleed Top Map showing real network location */}
      <View className="flex-1 relative">
        <WorldVpnMap
          activeLocation={networkLocation ?? undefined}
          connected={vpnStatus.running}
        />

        <View className="absolute inset-x-0 top-0 z-20">
          <Header />
        </View>

        {/* Status Overlay (fixed heights to prevent layout shifts) */}
        <View
          pointerEvents="none"
          style={{ paddingTop: Math.max(insets.top, 14) + 12 }}
          className="absolute inset-x-0 top-0 z-50 items-center gap-1.5"
        >
          <View className="h-7 w-7 items-center justify-center">
            {vpnStatus.running ? (
              <ShieldCheck size={26} color={theme.success} />
            ) : (
              <LockClosed size={26} color={theme.primary} />
            )}
          </View>
          <Text className="text-lg font-bold text-foreground">
            {vpnStatus.running
              ? t("safe_vpn_local_protected")
              : t("safe_vpn_unprotected")}
          </Text>
          <View
            className={`min-h-7 rounded-xl bg-surface/90 px-3.5 py-1.5 ${
              networkLocation ? "opacity-100" : "opacity-0"
            }`}
          >
            <Text className="text-xs font-medium text-foreground">
              {networkLocation
                ? `${countryFlag(networkLocation.code)} ${
                    isArabic ? networkLocation.nameAr : networkLocation.name
                  }${networkLocation.ip !== "—" ? ` • ${networkLocation.ip}` : ""}`
                : " "}
            </Text>
          </View>
        </View>
      </View>

      {/* Bottom Controls (stable height — no map resize on toggle) */}
      <View
        className="px-5 pt-1 gap-2 w-full max-w-xl self-center"
        style={{ paddingBottom: Math.max(insets.bottom, 8) + 72 }}
      >
        <View className="rounded-2xl bg-surface p-4 gap-3">
          <View className="flex-row items-center justify-between">
            <View className="flex-row items-center gap-2.5">
              <ShieldCheck
                size={18}
                color={vpnStatus.running ? theme.success : theme.textSecondary}
              />
              <Text className="text-sm font-semibold text-foreground">
                {t("safe_vpn_local_mode_label")}
              </Text>
            </View>
          </View>

          <View
            className={`flex-row items-center justify-between rounded-xl bg-background/70 px-3.5 py-2.5 ${
              vpnStatus.running ? "opacity-100" : "opacity-50"
            }`}
          >
            <Text className="text-xs text-muted-foreground">
              {t("safe_vpn_inspected_queries")}:{" "}
              <Text className="font-semibold text-foreground">
                {vpnStatus.running ? vpnStatus.inspectedCount : "—"}
              </Text>
            </Text>
            <Text className="text-xs text-muted-foreground">
              {t("safe_vpn_blocked_threats")}:{" "}
              <Text className="font-semibold text-primary">
                {vpnStatus.running ? vpnStatus.blockedCount : "—"}
              </Text>
            </Text>
          </View>

          <Text className="text-xs text-muted-foreground leading-4">
            {isAndroid
              ? isArabic
                ? "يعمل درع DNS محلياً على جهازك لحجب النطاقات الضارة فقط — لا يقوم بتغيير عنوان IP أو توجيه الاتصال عبر خادم خارجي."
                : "Local DNS Shield filters malicious domains on-device only — it does not change your IP or route traffic through a remote VPN server."
              : isArabic
                ? "درع DNS المحلي متاح حالياً على Android فقط — لا يقوم بتغيير عنوان IP أو توجيه الاتصال عبر خادم خارجي."
                : "Local DNS Shield is currently Android-only and filters domains on-device without routing traffic through a remote VPN server."}
          </Text>

          <Button
            size="lg"
            variant={vpnStatus.running ? "secondary" : "default"}
            disabled={busy || !isAndroid}
            onPress={() => void toggleLocalShield()}
          >
            <Text
              className={`text-base font-semibold ${
                vpnStatus.running
                  ? "text-foreground"
                  : "text-primary-foreground"
              }`}
            >
              {vpnStatus.running
                ? t("safe_vpn_disconnect_local")
                : t("safe_vpn_connect_local")}
            </Text>
          </Button>
        </View>
      </View>
    </View>
  );
}
