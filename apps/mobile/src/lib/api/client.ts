import { createSafeClient, type SafeClient } from "@safe/sdk";
import { SafeError } from "./types";

const DEFAULT_API_URL =
  process.env.EXPO_PUBLIC_API_URL || "http://127.0.0.1:8018";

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
    onUnauthorized: () => {
      onUnauthorized?.();
    },
  });
}

export const api = createMobileApiClient();

export function toSafeError(err: unknown): SafeError {
  return SafeError.fromUnknown(err);
}
