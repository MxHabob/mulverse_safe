import { createSafeClient } from "@safe/sdk";

const baseUrl =
  (typeof import.meta !== "undefined" &&
    (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL) ||
  "http://127.0.0.1:8018";

export const api = createSafeClient({
  baseUrl,
});
