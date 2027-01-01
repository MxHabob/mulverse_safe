import {
  fetchAgentBundleInfo,
  fetchLicenseSummary,
  get2faStatus,
  getOrgDataHeaders,
  getOrgDataUrl,
  invokeDesktop,
  listActiveSessions,
  listUserOrganizations,
  orgApi,
} from "#lib/api/client";
import { loadSnapshot } from "#lib/monitoring";

export const safeQueryKeys = {
  license: () => ["license"] as const,
  snapshot: (accessKey: string) => ["snapshot", accessKey || "local"] as const,
  agents: (accessKey: string) => ["agents", accessKey] as const,
  rules: (accessKey: string) => ["soc-rules", accessKey || "local"] as const,
  compliance: (accessKey: string) =>
    ["compliance-audit", accessKey || "local"] as const,
  organizations: (accessKey: string) =>
    ["user-organizations", accessKey] as const,
  twoFaStatus: (accessKey: string) => ["auth-2fa-status", accessKey] as const,
  sessions: (accessKey: string) => ["auth-sessions", accessKey] as const,
  members: (accessKey: string, orgId: string) =>
    ["org-members", accessKey, orgId] as const,
  agentBundle: (accessKey: string, serverUrl: string) =>
    ["agent-bundle-info", accessKey, serverUrl] as const,
};

export type AuditReport = {
  score: number;
  verified_count: number;
  unverified_count: number;
  mismatch_count: number;
  items: Array<{
    name: string;
    package_id: string;
    trust: "verified" | "unknown_publisher" | "certificate_mismatch";
    translated_permissions: Array<{
      permission: string;
      description: string;
      high_risk: boolean;
    }>;
  }>;
};

export type CorrelationRule = {
  id: string;
  name: string;
  enabled: boolean;
  protocol?: string | null;
  min_severity: string;
  min_alert_count: number;
  action: string;
  description: string;
  window_seconds?: number;
  auto_respond?: boolean;
  ttl_seconds?: number;
};

export type LocalSocStatus = {
  os: string;
  arch: string;
  simulation_mode: boolean;
  rules: CorrelationRule[];
};

export const safeQueries = {
  license: () => fetchLicenseSummary(),
  snapshot: (signal: AbortSignal, accessKey: string) =>
    loadSnapshot(signal, accessKey),
  agents: async (signal: AbortSignal, accessKey: string) => {
    const response = await orgApi.listAgents({
      signal,
      throwOnError: true,
      redirect: "error",
      cache: "no-store",
      headers: getOrgDataHeaders(accessKey),
    });
    return {
      contacts: response.data,
      truncated: response.response.headers.get("x-safe-truncated") === "true",
    };
  },
  rules: async (accessKey: string) => {
    const localStatus =
      (await invokeDesktop<LocalSocStatus>("get_local_soc_status")) ??
      undefined;
    let rules = localStatus?.rules ?? [];
    const headers = getOrgDataHeaders(accessKey);
    if (headers.Authorization) {
      const res = await fetch(`${getOrgDataUrl()}/api/v1/desktop/rules`, {
        headers,
      });
      if (res.ok) {
        rules = (await res.json()) as CorrelationRule[];
      }
    }
    return { localStatus, rules };
  },
  organizations: () => listUserOrganizations(),
  twoFaStatus: (accessKey: string) => get2faStatus(accessKey),
  sessions: (accessKey: string) => listActiveSessions(accessKey),
  agentBundle: (accessKey: string, orgId = "") =>
    fetchAgentBundleInfo(accessKey, orgId),
  compliance: async (accessKey: string): Promise<AuditReport> => {
    const headers = getOrgDataHeaders(accessKey);
    if (!headers.Authorization) {
      const localReport = await invokeDesktop<AuditReport>(
        "run_local_compliance_audit",
      );
      if (!localReport) throw new Error("Local desktop runtime unavailable");
      return localReport;
    }
    const software =
      (await invokeDesktop<unknown[]>("list_installed_software")) ?? [];
    const res = await fetch(
      `${getOrgDataUrl()}/api/v1/desktop/compliance/audit`,
      {
        method: "POST",
        headers: {
          ...headers,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          software,
          trusted_certs: {},
        }),
      },
    );
    if (!res.ok) {
      const localReport = await invokeDesktop<AuditReport>(
        "run_local_compliance_audit",
      );
      if (localReport) return localReport;
      throw new Error(`HTTP ${res.status}`);
    }
    return (await res.json()) as AuditReport;
  },
};
