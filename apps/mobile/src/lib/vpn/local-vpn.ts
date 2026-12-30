import { requireOptionalNativeModule } from "expo-modules-core";
import { Platform } from "react-native";

export interface LocalVpnStatus {
  running: boolean;
  inspectedCount: number;
  blockedCount: number;
  lastBlockedDomain: string;
}

interface NativeVpnModule {
  startLocalVpnAsync?: (
    blockedDomainsJson: string,
  ) => Promise<{ status?: string }>;
  stopLocalVpnAsync?: () => Promise<boolean>;
  syncVpnBlocklistAsync?: (blockedDomainsJson: string) => Promise<boolean>;
  getLocalVpnStatusAsync?: () => Promise<LocalVpnStatus>;
}

const DEFAULT_BLOCKED_DOMAINS = [
  "doubleclick.net",
  "pagead2.googlesyndication.com",
  "app-measurement.com",
  "login-verify-update.com",
  "secure-bank-alert.com",
  "anydesk-support-help.com",
];

function getVpnModule(): NativeVpnModule | null {
  if (Platform.OS !== "android") return null;
  return requireOptionalNativeModule<NativeVpnModule>("DeviceApps");
}

export async function startLocalVpn(
  extraDomains: string[] = [],
): Promise<"started" | "permission_requested" | "unavailable"> {
  const mod = getVpnModule();
  if (!mod?.startLocalVpnAsync) return "unavailable";
  try {
    const merged = Array.from(
      new Set([...DEFAULT_BLOCKED_DOMAINS, ...extraDomains]),
    );
    const res = await mod.startLocalVpnAsync(JSON.stringify(merged));
    if (res?.status === "started") return "started";
    if (res?.status === "permission_requested") return "permission_requested";
    return "unavailable";
  } catch {
    return "unavailable";
  }
}

export async function stopLocalVpn(): Promise<boolean> {
  const mod = getVpnModule();
  if (!mod?.stopLocalVpnAsync) return false;
  try {
    return await mod.stopLocalVpnAsync();
  } catch {
    return false;
  }
}

export async function getLocalVpnStatus(): Promise<LocalVpnStatus> {
  const mod = getVpnModule();
  if (!mod?.getLocalVpnStatusAsync) {
    return {
      running: false,
      inspectedCount: 0,
      blockedCount: 0,
      lastBlockedDomain: "",
    };
  }
  try {
    return await mod.getLocalVpnStatusAsync();
  } catch {
    return {
      running: false,
      inspectedCount: 0,
      blockedCount: 0,
      lastBlockedDomain: "",
    };
  }
}
