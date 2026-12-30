import { createSafeClient } from "@safe/sdk";

export const configuredApi =
  typeof import.meta !== "undefined" &&
  (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL;

const SERVER_URL_KEY = "safe.server_url";

export function getServerUrl(): string {
  if (typeof localStorage !== "undefined") {
    const saved = localStorage.getItem(SERVER_URL_KEY)?.trim();
    if (saved) return saved.replace(/\/+$/, "");
  }
  return (configuredApi || "https://api.mulverse.com").replace(/\/+$/, "");
}

export let apiUrl = getServerUrl();
export let api = createSafeClient({ baseUrl: apiUrl });

export function setServerUrl(url: string): void {
  const normalized = url.trim().replace(/\/+$/, "");
  if (typeof localStorage !== "undefined") {
    if (normalized) localStorage.setItem(SERVER_URL_KEY, normalized);
    else localStorage.removeItem(SERVER_URL_KEY);
  }
  apiUrl = getServerUrl();
  api = createSafeClient({ baseUrl: apiUrl });
}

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
  valid_until?: string | null;
  days_until_expiry?: number | null;
  is_trial?: boolean;
  is_operational?: boolean;
  is_configured?: boolean;
  last_error?: string | null;
  trial_days_remaining?: number | null;
  enabled_features?: string[];
  entitlements?: string[];
  limits?: Array<{ key: string; max_value: number | null; unit: string }>;
};

function notifyLicenseUpdated() {
  if (typeof window !== "undefined") {
    window.dispatchEvent(new CustomEvent("safe-license-updated"));
  }
}

function mapServerLicense(data: {
  state: string;
  installation_id: string;
  plan_code?: string | null;
}): LicenseSummary {
  const lower = data.state.toLowerCase();
  return {
    state: data.state,
    installation_id: data.installation_id,
    plan_code: data.plan_code ?? null,
    is_trial: lower.includes("trial"),
    is_operational:
      lower.includes("active") ||
      lower.includes("trial") ||
      lower.includes("grace"),
  };
}

export async function fetchLicenseSummary(): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("get_license_summary");
  if (desktop) return desktop;
  const res = await api.getLicenseState();
  if (!res.data) return null;
  return mapServerLicense(res.data);
}

export async function activateLicenseKey(
  productKey: string,
  organizationId?: string,
): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("activate_license_key", {
    productKey,
    organizationId: organizationId ?? null,
  });
  if (desktop) {
    notifyLicenseUpdated();
    return desktop;
  }
  const res = await api.activateLicense({
    body: {
      product_key: productKey,
      organization_id: organizationId ?? null,
    },
    throwOnError: true,
  });
  if (!res.data) return null;
  notifyLicenseUpdated();
  return mapServerLicense(res.data);
}

export type TrialProfileInput = {
  organizationId?: string;
  organizationName?: string;
  organizationNameAr?: string;
  institutionType?: string;
  organizationSize?: string;
  countryCode?: string;
  countryName?: string;
  regionName?: string;
  city?: string;
  adminName?: string;
  adminEmail?: string;
  adminPhone?: string;
};

export async function startLicenseTrial(
  input?: TrialProfileInput,
): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("start_license_trial", {
    profile: input ?? {},
  });
  if (desktop) {
    notifyLicenseUpdated();
    return desktop;
  }
  return await fetchLicenseSummary();
}

export async function refreshLicenseState(
  organizationId?: string,
): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("refresh_license", {
    organizationId: organizationId ?? null,
  });
  if (desktop) {
    notifyLicenseUpdated();
    return desktop;
  }
  return await fetchLicenseSummary();
}

export async function deactivateLicenseKey(): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("deactivate_license");
  if (desktop) {
    notifyLicenseUpdated();
    return desktop;
  }
  return await fetchLicenseSummary();
}

export type AuthSession = {
  access_token: string;
  refresh_token?: string;
  user_id?: string;
  organization_id?: string;
  role?: string;
  display_name?: string;
  email?: string;
  user?: { email?: string; display_name?: string; name?: string };
  organization?: { id?: string; name?: string };
};

export function getSessionUserName(session: AuthSession): string {
  return (
    session.display_name ||
    session.email ||
    session.user?.display_name ||
    session.user?.name ||
    session.user?.email ||
    ""
  );
}

export function getSessionOrganizationId(session: AuthSession): string {
  return session.organization_id || session.organization?.id || "";
}

export async function checkServerHealth(url: string): Promise<boolean> {
  const clean = url.trim().replace(/\/+$/, "");
  if (!clean) return false;
  const probe = createSafeClient({ baseUrl: clean });
  const res = await probe.healthCheck();
  return !res.error && Boolean(res.response?.ok);
}

export function extractApiError(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message) return err.message;
  if (typeof err === "string" && err) return err;
  if (typeof err === "object" && err !== null) {
    const rec = err as Record<string, unknown>;
    for (const key of ["message", "error", "detail"]) {
      const val = rec[key];
      if (typeof val === "string" && val.trim()) return val;
    }
  }
  return fallback;
}

export async function registerOrganizationAndAdmin(input: {
  organizationName: string;
  displayName: string;
  email: string;
  password: string;
}): Promise<AuthSession> {
  const res = await api.register({
    body: {
      organization_name: input.organizationName,
      display_name: input.displayName,
      email: input.email,
      password: input.password,
    },
    throwOnError: true,
  });
  return res.data as unknown as AuthSession;
}

export async function loginSaasAccount(
  email: string,
  password: string,
): Promise<AuthSession> {
  const res = await api.login({
    body: { email, password },
    throwOnError: true,
  });
  return res.data as unknown as AuthSession;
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
