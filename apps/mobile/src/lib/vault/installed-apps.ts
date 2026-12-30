import { requireOptionalNativeModule } from "expo-modules-core";
import { Linking } from "react-native";

export interface DetectedDeviceApp {
  name: string;
  domain: string;
  packageName?: string;
  iconUri?: string;
}

interface NativeDeviceAppsModule {
  getInstalledAppsAsync?: () => Promise<
    Array<{ name: string; packageName: string; iconUri?: string }>
  >;
}

const FALLBACK_SCHEMES: Array<{
  name: string;
  domain: string;
  scheme: string;
}> = [
  { name: "WhatsApp", domain: "whatsapp.com", scheme: "whatsapp://" },
  { name: "Telegram", domain: "telegram.org", scheme: "tg://" },
  { name: "Instagram", domain: "instagram.com", scheme: "instagram://" },
  { name: "Chrome", domain: "google.com", scheme: "googlechrome://" },
];

let cachedApps: DetectedDeviceApp[] | null = null;
let inflightPromise: Promise<DetectedDeviceApp[]> | null = null;

/**
 * Returns real installed launcher apps & icons via the native DeviceApps module,
 * cached in memory for instant modal opening.
 */
export async function detectInstalledApps(
  forceRefresh = false,
): Promise<DetectedDeviceApp[]> {
  if (cachedApps && !forceRefresh) {
    return cachedApps;
  }
  if (inflightPromise && !forceRefresh) {
    return inflightPromise;
  }

  inflightPromise = (async () => {
    const nativeMod =
      requireOptionalNativeModule<NativeDeviceAppsModule>("DeviceApps");
    if (nativeMod?.getInstalledAppsAsync) {
      try {
        const list = await nativeMod.getInstalledAppsAsync();
        cachedApps = list.map((app) => ({
          name: app.name,
          domain: app.packageName,
          packageName: app.packageName,
          iconUri: app.iconUri,
        }));
        return cachedApps;
      } catch {
        // Fallback below
      }
    }

    const checks = await Promise.all(
      FALLBACK_SCHEMES.map(async (entry) => {
        try {
          const supported = await Linking.canOpenURL(entry.scheme);
          return supported ? { name: entry.name, domain: entry.domain } : null;
        } catch {
          return null;
        }
      }),
    );
    cachedApps = checks
      .filter((item): item is DetectedDeviceApp => item !== null)
      .sort((a, b) => a.name.localeCompare(b.name));
    return cachedApps;
  })();

  try {
    return await inflightPromise;
  } finally {
    inflightPromise = null;
  }
}
