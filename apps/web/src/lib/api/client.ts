import { createSafeClient } from "@safe/sdk";

export const configuredApi =
  typeof import.meta !== "undefined" &&
  (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL;

export const apiUrl = configuredApi || "https://api.mulverse.com";
export const api = createSafeClient({ baseUrl: apiUrl });

type TauriGlobal = {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
};

export async function invokeDesktop<T>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T | null> {
  const tauri = (globalThis as unknown as TauriGlobal).__TAURI_INTERNALS__;
  if (!tauri?.invoke) return null;
  return await tauri.invoke<T>(cmd, args);
}

export type LicenseSummary = {
  state: string;
  installation_id: string;
  plan_code: string | null;
  is_trial?: boolean;
  trial_days_remaining?: number | null;
  entitlements?: string[];
};

export async function fetchLicenseSummary(): Promise<LicenseSummary | null> {
  return await invokeDesktop<LicenseSummary>("get_license_summary");
}

export async function activateLicenseKey(
  productKey: string,
): Promise<LicenseSummary | null> {
  return await invokeDesktop<LicenseSummary>("activate_license_key", {
    productKey,
  });
}

export async function loginSaasAccount(
  identifier: string,
  password: string,
): Promise<{ access_token: string; user: { email: string; name?: string } }> {
  const res = await fetch(`${apiUrl}/api/v1/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ identifier, password }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return (await res.json()) as {
    access_token: string;
    user: { email: string; name?: string };
  };
}

export type AutonomousDecision = {
  id: string;
  rule_id: string;
  rule_name: string;
  action:
    | "block_source"
    | "block_destination"
    | "isolate_device"
    | "investigate";
  target_ip: string;
  severity: string;
  risk_score: number;
  matched_alerts: number;
  ttl_seconds: number;
  guardrail_blocked: boolean;
  reason: string;
};

export type TelemetryStreamPayload = {
  alerts_count: number;
  incidents_count: number;
  decisions: AutonomousDecision[];
  ts: string;
};

export async function correlateSoc(
  accessToken: string,
  safeIps: string[] = [],
): Promise<{ decisions: AutonomousDecision[] }> {
  const res = await fetch(`${apiUrl}/api/v1/desktop/soc/correlate`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ safe_ips: safeIps }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  return (await res.json()) as { decisions: AutonomousDecision[] };
}

export function subscribeSocStream(
  accessToken: string,
  onTelemetry: (payload: TelemetryStreamPayload) => void,
): () => void {
  const controller = new AbortController();
  void (async () => {
    try {
      const res = await fetch(`${apiUrl}/api/v1/desktop/stream`, {
        headers: { Authorization: `Bearer ${accessToken}` },
        signal: controller.signal,
      });
      if (!res.ok || !res.body) return;
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      while (!controller.signal.aborted) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let idx = buffer.indexOf("\n\n");
        while (idx !== -1) {
          const chunk = buffer.slice(0, idx);
          buffer = buffer.slice(idx + 2);
          const dataLine = chunk
            .split("\n")
            .find((line) => line.startsWith("data:"));
          if (dataLine) {
            try {
              onTelemetry(
                JSON.parse(dataLine.slice(5).trim()) as TelemetryStreamPayload,
              );
            } catch {
              // Ignore malformed chunk
            }
          }
          idx = buffer.indexOf("\n\n");
        }
      }
    } catch {
      // Stream closed
    }
  })();
  return () => controller.abort();
}
