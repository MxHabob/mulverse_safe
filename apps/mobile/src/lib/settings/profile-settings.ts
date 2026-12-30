import { useCallback, useEffect, useState } from "react";
import { getSecureItem, setSecureItem } from "@/lib/api/storage";

const PROFILE_SETTINGS_KEY = "safe.profile_settings";

export interface ProfileSettings {
  biometricLock: boolean;
  screenBlock: boolean;
  dnsBlocking: boolean;
  screenShareGuard: boolean;
  notificationAnalysis: boolean;
  autoLock: boolean;
  clearClipboard: boolean;
  haptics: boolean;
  scamAlerts: boolean;
  appNotifGuard: boolean;
  screenAlerts: boolean;
  ruleUpdates: boolean;
  elderMode: boolean;
  guardianContact: string;
}

export const DEFAULT_PROFILE_SETTINGS: ProfileSettings = {
  biometricLock: true,
  screenBlock: true,
  dnsBlocking: true,
  screenShareGuard: true,
  notificationAnalysis: true,
  autoLock: true,
  clearClipboard: true,
  haptics: true,
  scamAlerts: true,
  appNotifGuard: true,
  screenAlerts: true,
  ruleUpdates: true,
  elderMode: false,
  guardianContact: "",
};

let cachedSettings: ProfileSettings = DEFAULT_PROFILE_SETTINGS;

export function useProfileSettings() {
  const [settings, setSettings] = useState<ProfileSettings>(cachedSettings);

  useEffect(() => {
    let active = true;
    void getSecureItem(PROFILE_SETTINGS_KEY).then((raw) => {
      if (!active || !raw) return;
      try {
        const parsed = JSON.parse(raw) as Partial<ProfileSettings>;
        const merged = { ...DEFAULT_PROFILE_SETTINGS, ...parsed };
        cachedSettings = merged;
        setSettings(merged);
      } catch {
        // ignore malformed JSON
      }
    });
    return () => {
      active = false;
    };
  }, []);

  const updateSetting = useCallback(
    <K extends keyof ProfileSettings>(key: K, value: ProfileSettings[K]) => {
      setSettings((prev) => {
        const next = { ...prev, [key]: value };
        cachedSettings = next;
        void setSecureItem(PROFILE_SETTINGS_KEY, JSON.stringify(next));
        return next;
      });
    },
    [],
  );

  return { settings, updateSetting };
}
