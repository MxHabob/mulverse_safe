import { requireOptionalNativeModule } from "expo-modules-core";
import { Platform } from "react-native";
import type { VaultCredential } from "./vault-store";

interface NativeAutofillModule {
  syncAutofillCredentialsAsync?: (credentialsJson: string) => Promise<boolean>;
  isAutofillEnabledAsync?: () => Promise<boolean>;
  openAutofillSettingsAsync?: () => Promise<boolean>;
}

function getAutofillModule(): NativeAutofillModule | null {
  if (Platform.OS !== "android") return null;
  return requireOptionalNativeModule<NativeAutofillModule>("DeviceApps");
}

export async function syncCredentialsToSystemAutofill(
  credentials: VaultCredential[],
): Promise<void> {
  const mod = getAutofillModule();
  if (!mod?.syncAutofillCredentialsAsync) return;
  try {
    await mod.syncAutofillCredentialsAsync(JSON.stringify(credentials));
  } catch {
    // Safe no-op when native module isn't compiled into current dev binary
  }
}

export async function isSystemAutofillEnabled(): Promise<boolean> {
  const mod = getAutofillModule();
  if (!mod?.isAutofillEnabledAsync) return false;
  try {
    return await mod.isAutofillEnabledAsync();
  } catch {
    return false;
  }
}

export async function requestSystemAutofill(): Promise<boolean> {
  const mod = getAutofillModule();
  if (!mod?.openAutofillSettingsAsync) return false;
  try {
    return await mod.openAutofillSettingsAsync();
  } catch {
    return false;
  }
}
