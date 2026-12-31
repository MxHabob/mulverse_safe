import { createSafeClient } from "@safe/sdk";

export const configuredApi =
  typeof import.meta !== "undefined" &&
  (import.meta as { env?: Record<string, string> }).env?.VITE_API_URL;

const SERVER_URL_KEY = "safe.server_url";
const LAST_EMAIL_KEY = "safe.last_email";

export function readStorage(key: string): string {
  if (typeof localStorage === "undefined") return "";
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return "";
  }
}

export function writeStorage(key: string, value: string): void {
  if (typeof localStorage === "undefined") return;
  try {
    if (value) localStorage.setItem(key, value);
    else localStorage.removeItem(key);
  } catch {
    // ignore storage quota / privacy mode errors
  }
}

export function removeStorage(key: string): void {
  if (typeof localStorage === "undefined") return;
  try {
    localStorage.removeItem(key);
  } catch {
    // ignore
  }
}

export function getLastEmail(): string {
  return readStorage(LAST_EMAIL_KEY).trim();
}

export function setLastEmail(email: string): void {
  writeStorage(LAST_EMAIL_KEY, email.trim());
}

export function isJwtExpiringSoon(token: string, skewSeconds = 60): boolean {
  if (!token) return true;
  const parts = token.split(".");
  if (parts.length < 2) return false;
  try {
    const b64 = parts[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = b64.padEnd(Math.ceil(b64.length / 4) * 4, "=");
    const payload = JSON.parse(atob(padded)) as { exp?: unknown };
    if (typeof payload.exp !== "number") return false;
    return payload.exp * 1000 <= Date.now() + skewSeconds * 1000;
  } catch {
    return false;
  }
}

export function getServerUrl(): string {
  const saved = readStorage(SERVER_URL_KEY).trim();
  if (saved) return saved.replace(/\/+$/, "");
  return (configuredApi || "https://p01--safa--6mxqvhvxzltc.code.run").replace(/\/+$/, "");
}

type AuthHooks = {
  refreshAccessToken?: () => Promise<string | null>;
  onUnauthorized?: () => void;
};

let authHooks: AuthHooks = {};

export function registerAuthHooks(hooks: AuthHooks): void {
  authHooks = hooks;
}

function buildSafeClient(baseUrl: string) {
  return createSafeClient({
    baseUrl,
    headers: (): Record<string, string> => {
      const token = readStorage("safe.access_token");
      return token ? { Authorization: `Bearer ${token}` } : {};
    },
    refreshAccessToken: async () => {
      if (!authHooks.refreshAccessToken) return null;
      return await authHooks.refreshAccessToken();
    },
    onUnauthorized: () => {
      authHooks.onUnauthorized?.();
    },
  });
}

export let apiUrl = getServerUrl();
export let api = buildSafeClient(apiUrl);

export function setServerUrl(url: string): void {
  const normalized = url.trim().replace(/\/+$/, "");
  writeStorage(SERVER_URL_KEY, normalized);
  apiUrl = getServerUrl();
  api = buildSafeClient(apiUrl);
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
  profile?: TrialProfileInput,
): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("activate_license_key", {
    productKey,
    organizationId: organizationId ?? null,
    profile: profile ?? null,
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
  const res = await fetch(`${apiUrl}/api/v1/license/refresh`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ organization_id: organizationId ?? null }),
  });
  if (res.ok) {
    const data = (await res.json()) as {
      state: string;
      installation_id: string;
      plan_code?: string | null;
    };
    notifyLicenseUpdated();
    return mapServerLicense(data);
  }
  return await fetchLicenseSummary();
}

export async function deactivateLicenseKey(): Promise<LicenseSummary | null> {
  const desktop = await invokeDesktop<LicenseSummary>("deactivate_license");
  if (desktop) {
    notifyLicenseUpdated();
    return desktop;
  }
  const res = await fetch(`${apiUrl}/api/v1/license/deactivate`, {
    method: "POST",
  });
  if (res.ok) {
    const data = (await res.json()) as {
      state: string;
      installation_id: string;
      plan_code?: string | null;
    };
    notifyLicenseUpdated();
    return mapServerLicense(data);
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

export function getSessionRole(session: AuthSession): string {
  return session.role || "";
}

export type OrganizationSummary = {
  id: string;
  name: string;
  slug: string;
  role: string;
  plan_tier: string;
};

export async function requestEmailOtpCode(
  email: string,
): Promise<{ expires_in_seconds?: number }> {
  const res = await api.requestEmailCode({
    body: { email },
    throwOnError: true,
  });
  return (res.data as unknown as { expires_in_seconds?: number }) ?? {};
}

export async function verifyEmailOtpCode(input: {
  email: string;
  code: string;
  displayName?: string;
  organizationName?: string;
}): Promise<AuthSession> {
  const res = await api.verifyEmailCode({
    body: {
      email: input.email,
      code: input.code,
      display_name: input.displayName ?? null,
      organization_name: input.organizationName ?? null,
    },
    throwOnError: true,
  });
  return res.data as unknown as AuthSession;
}

export async function listUserOrganizations(): Promise<OrganizationSummary[]> {
  const res = await api.listOrganizations({ throwOnError: true });
  return (res.data as unknown as OrganizationSummary[]) ?? [];
}

export async function createUserOrganization(
  name: string,
): Promise<AuthSession> {
  const res = await api.createOrganization({
    body: { name },
    throwOnError: true,
  });
  return res.data as unknown as AuthSession;
}

export async function switchUserOrganization(
  organizationId: string,
): Promise<AuthSession> {
  const res = await api.switchOrganization({
    body: { organization_id: organizationId },
    throwOnError: true,
  });
  return res.data as unknown as AuthSession;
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
