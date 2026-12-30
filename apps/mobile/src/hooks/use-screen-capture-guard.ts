import { requireOptionalNativeModule } from "expo-modules-core";
import { useEffect } from "react";
import { Platform } from "react-native";

interface DeviceAppsProtectionModule {
  setScreenProtectionAsync?: (enabled: boolean) => Promise<boolean>;
}

interface ExpoScreenCaptureModule {
  preventScreenCaptureAsync?: (key?: string) => Promise<void>;
  allowScreenCaptureAsync?: (key?: string) => Promise<void>;
}

/**
 * Prevents screenshots and screen recording (Android FLAG_SECURE / iOS capture guard)
 * on sensitive screens such as Vault, Passwords, 2FA, and OTP verification.
 */
export function useScreenCaptureGuard(
  enabled = true,
  key = "mulverse-safe-guard",
) {
  useEffect(() => {
    if (!enabled || Platform.OS === "web") return;

    const deviceApps =
      requireOptionalNativeModule<DeviceAppsProtectionModule>("DeviceApps");
    const screenCapture =
      requireOptionalNativeModule<ExpoScreenCaptureModule>("ExpoScreenCapture");

    if (deviceApps?.setScreenProtectionAsync) {
      void deviceApps.setScreenProtectionAsync(true).catch(() => {});
    }
    if (screenCapture?.preventScreenCaptureAsync) {
      void screenCapture.preventScreenCaptureAsync(key).catch(() => {});
    }

    return () => {
      if (deviceApps?.setScreenProtectionAsync) {
        void deviceApps.setScreenProtectionAsync(false).catch(() => {});
      }
      if (screenCapture?.allowScreenCaptureAsync) {
        void screenCapture.allowScreenCaptureAsync(key).catch(() => {});
      }
    };
  }, [enabled, key]);
}
