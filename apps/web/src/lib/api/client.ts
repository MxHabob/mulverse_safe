import { createSafeClient } from "@safe/sdk";

export const configuredApi =
  typeof import.meta !== "undefined" &&
  (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL;

export const api = createSafeClient({
  baseUrl: configuredApi || "http://127.0.0.1:8018",
});
