import {
  createSafeClient,
  refresh as sdkRefresh,
  type SafeClient,
} from "@safe/sdk";
import {
  deleteSecureItem,
  getSecureItem,
  setSecureItem,
  STORAGE_KEYS,
} from "./storage";
import { SafeError } from "./types";

const DEFAULT_API_URL = (
  process.env.EXPO_PUBLIC_API_URL || "http://127.0.0.1:8018"
).replace(/\/+$/, "");

let activeToken: string | null = null;
let activeBaseUrl = DEFAULT_API_URL;

export function setApiAccessToken(token: string | null): void {
  activeToken = token;
}

export function setApiBaseUrl(url: string): void {
  activeBaseUrl = url;
}

export function getApiBaseUrl(): string {
  return activeBaseUrl;
}

export function createMobileApiClient(
  baseUrl = activeBaseUrl,
  onUnauthorized?: () => void,
): SafeClient {
  return createSafeClient({
    baseUrl,
    headers: () => {
      const headers: Record<string, string> = {};
      if (activeToken) {
        headers.Authorization = `Bearer ${activeToken}`;
      }
      return headers;
    },
    refreshAccessToken: async () => {
      const storedRefresh = await getSecureItem(STORAGE_KEYS.REFRESH_TOKEN);
      if (!storedRefresh) return null;
      try {
        const res = await sdkRefresh({
          baseUrl,
          body: { refresh_token: storedRefresh },
        });
        if (!res.data) return null;
        await Promise.all([
          setSecureItem(STORAGE_KEYS.TOKEN, res.data.access_token),
          setSecureItem(STORAGE_KEYS.REFRESH_TOKEN, res.data.refresh_token),
        ]);
        activeToken = res.data.access_token;
        return res.data.access_token;
      } catch {
        await Promise.all([
          deleteSecureItem(STORAGE_KEYS.TOKEN),
          deleteSecureItem(STORAGE_KEYS.REFRESH_TOKEN),
        ]);
        activeToken = null;
        return null;
      }
    },
    onTokenRefreshed: (token) => {
      activeToken = token;
    },
    onUnauthorized: () => {
      onUnauthorized?.();
    },
  });
}

export const api = createMobileApiClient();

export function toSafeError(err: unknown): SafeError {
  return SafeError.fromUnknown(err);
}
