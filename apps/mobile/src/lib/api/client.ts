import { createSafeClient } from "@safe/sdk";

const baseUrl =
  process.env.EXPO_PUBLIC_API_URL || "http://127.0.0.1:8018";

export const api = createSafeClient({
  baseUrl,
});
