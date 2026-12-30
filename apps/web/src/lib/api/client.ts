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
  accessKey: string,
  safeIps: string[] = [],
): Promise<{ decisions: AutonomousDecision[] }> {
  const res = await fetch(`${apiUrl}/api/v1/desktop/soc/correlate`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessKey}`,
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
  accessKey: string,
  onTelemetry: (payload: TelemetryStreamPayload) => void,
): () => void {
  const controller = new AbortController();
  void (async () => {
    try {
      const res = await fetch(`${apiUrl}/api/v1/desktop/stream`, {
        headers: { Authorization: `Bearer ${accessKey}` },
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
              // Ignore malformed event chunk
            }
          }
          idx = buffer.indexOf("\n\n");
        }
      }
    } catch {
      // Stream closed or aborted
    }
  })();
  return () => controller.abort();
}
