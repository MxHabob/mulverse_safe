import { requireOptionalNativeModule } from "expo-modules-core";
import { Platform } from "react-native";

export interface InstalledAppAuditItem {
  name: string;
  packageName: string;
  iconUri?: string;
  sha256?: string;
  dangerousPermissions?: string;
}

export interface NotificationAlertItem {
  id: string;
  packageName: string;
  title: string;
  text: string;
  timestamp: number;
  suspicious: boolean;
}

export interface CallShieldStatus {
  enabled: boolean;
  blockedCallsCount: number;
  lastBlockedNumber: string;
}

interface NativeDeviceGuardsModule {
  getInstalledAppsAuditAsync?: () => Promise<InstalledAppAuditItem[]>;
  getInstalledAppsAsync?: () => Promise<InstalledAppAuditItem[]>;
  isCallShieldEnabledAsync?: () => Promise<boolean>;
  requestCallShieldRoleAsync?: () => Promise<boolean>;
  syncCallBlocklistAsync?: (
    prefixesJson: string,
    numbersJson: string,
  ) => Promise<boolean>;
  getCallShieldStatusAsync?: () => Promise<{
    blockedCallsCount: number;
    lastBlockedNumber: string;
  }>;
  isNotificationGuardEnabledAsync?: () => Promise<boolean>;
  openNotificationGuardSettingsAsync?: () => Promise<boolean>;
  getRecentNotificationAlertsAsync?: () => Promise<NotificationAlertItem[]>;
  clearNotificationAlertsAsync?: () => Promise<boolean>;
}

function getGuardsModule(): NativeDeviceGuardsModule | null {
  if (Platform.OS !== "android") return null;
  return requireOptionalNativeModule<NativeDeviceGuardsModule>("DeviceApps");
}

export async function fetchInstalledAppsAudit(): Promise<
  InstalledAppAuditItem[]
> {
  const mod = getGuardsModule();
  if (mod?.getInstalledAppsAuditAsync) {
    try {
      return await mod.getInstalledAppsAuditAsync();
    } catch {
      return [];
    }
  }
  if (!mod?.getInstalledAppsAsync) return [];
  try {
    return await mod.getInstalledAppsAsync();
  } catch {
    return [];
  }
}

export async function fetchCallShieldStatus(): Promise<CallShieldStatus> {
  const mod = getGuardsModule();
  if (!mod?.isCallShieldEnabledAsync || !mod?.getCallShieldStatusAsync) {
    return { enabled: false, blockedCallsCount: 0, lastBlockedNumber: "" };
  }
  try {
    const [enabled, status] = await Promise.all([
      mod.isCallShieldEnabledAsync(),
      mod.getCallShieldStatusAsync(),
    ]);
    return {
      enabled,
      blockedCallsCount: status.blockedCallsCount ?? 0,
      lastBlockedNumber: status.lastBlockedNumber ?? "",
    };
  } catch {
    return { enabled: false, blockedCallsCount: 0, lastBlockedNumber: "" };
  }
}

export async function enableCallShield(): Promise<boolean> {
  const mod = getGuardsModule();
  if (!mod?.requestCallShieldRoleAsync) return false;
  try {
    return await mod.requestCallShieldRoleAsync();
  } catch {
    return false;
  }
}

export async function updateCallShieldRules(
  prefixes: string[],
  numbers: string[],
): Promise<boolean> {
  const mod = getGuardsModule();
  if (!mod?.syncCallBlocklistAsync) return false;
  try {
    return await mod.syncCallBlocklistAsync(
      JSON.stringify(prefixes),
      JSON.stringify(numbers),
    );
  } catch {
    return false;
  }
}

export async function fetchNotificationGuardState(): Promise<{
  enabled: boolean;
  alerts: NotificationAlertItem[];
}> {
  const mod = getGuardsModule();
  if (
    !mod?.isNotificationGuardEnabledAsync ||
    !mod?.getRecentNotificationAlertsAsync
  ) {
    return { enabled: false, alerts: [] };
  }
  try {
    const [enabled, alerts] = await Promise.all([
      mod.isNotificationGuardEnabledAsync(),
      mod.getRecentNotificationAlertsAsync(),
    ]);
    return { enabled, alerts };
  } catch {
    return { enabled: false, alerts: [] };
  }
}

export async function openNotificationGuardSettings(): Promise<boolean> {
  const mod = getGuardsModule();
  if (!mod?.openNotificationGuardSettingsAsync) return false;
  try {
    return await mod.openNotificationGuardSettingsAsync();
  } catch {
    return false;
  }
}

export async function clearNotificationGuardAlerts(): Promise<boolean> {
  const mod = getGuardsModule();
  if (!mod?.clearNotificationAlertsAsync) return false;
  try {
    return await mod.clearNotificationAlertsAsync();
  } catch {
    return false;
  }
}
