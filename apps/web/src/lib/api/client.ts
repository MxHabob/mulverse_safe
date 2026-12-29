import { createSafeClient } from "@safe/sdk";

export const configuredApi =
  typeof import.meta !== "undefined" &&
  (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL;

export const apiUrl = configuredApi || "http://127.0.0.1:8018";
export const api = createSafeClient({ baseUrl: apiUrl });

export function canSendKey() {
  try {
    const url = new URL(apiUrl);
    return (
      !url.username &&
      !url.password &&
      (url.protocol === "https:" ||
        (url.protocol === "http:" &&
          ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)))
    );
  } catch {
    return false;
  }
}
