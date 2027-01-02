import type {
  NetworkDevice,
  PacketCaptureSession,
  SecurityIncident,
  ThreatSeverity,
  ZeekAlert,
} from "@safe/sdk";
import {
  getOrgDataHeaders,
  getOrgDataUrl,
  invokeDesktop,
  orgApi,
} from "./api/client";

export type SocPosture = {
  engines: string[];
  active_rule_count: number;
  simulation_mode: boolean;
  devices_count: number;
  alerts_count: number;
  open_incidents_count: number;
  contained_incidents_count: number;
  pcap_sessions_count: number;
};

export type Snapshot = {
  devices: NetworkDevice[];
  incidents: SecurityIncident[];
  alerts: ZeekAlert[];
  sessions: PacketCaptureSession[];
  posture?: SocPosture;
};

export type Section =
  | "overview"
  | "devices"
  | "incidents"
  | "alerts"
  | "attack-map"
  | "sessions"
  | "policies"
  | "compliance"
  | "licensing"
  | "changelog"
  | "account"
  | "settings";

export function getSectionPath(section: Section): string {
  return section === "overview" ? "/" : `/${section}`;
}

export function getSectionFromPath(pathname: string): Section {
  const seg = pathname.split("/").filter(Boolean)[0];
  switch (seg) {
    case "devices":
    case "incidents":
    case "alerts":
    case "attack-map":
    case "sessions":
    case "policies":
    case "compliance":
    case "licensing":
    case "changelog":
    case "account":
    case "settings":
      return seg;
    default:
      return "overview";
  }
}

export const levels: ThreatSeverity[] = ["critical", "high", "medium", "low"];

export async function loadSnapshot(signal: AbortSignal, authToken = "") {
  const headers = getOrgDataHeaders(authToken);
  if (!headers.Authorization) {
    const local = await invokeDesktop<Snapshot>("get_local_soc_snapshot");
    if (local) {
      return { snapshot: local, truncated: false };
    }
    return {
      snapshot: {
        devices: [],
        incidents: [],
        alerts: [],
        sessions: [],
      } satisfies Snapshot,
      truncated: false,
    };
  }

  const options = {
    signal,
    throwOnError: true,
    redirect: "error",
    cache: "no-store",
    headers,
  } as const;

  const baseUrl = getOrgDataUrl();
  const [devicesRes, incidentsRes, alertsRes, sessionsRes, postureRes] =
    await Promise.allSettled([
      orgApi.listDevices(options),
      orgApi.listIncidents(options),
      orgApi.listZeekAlerts(options),
      orgApi.listPcapSessions(options),
      fetch(`${baseUrl}/api/v1/desktop/posture`, {
        signal,
        headers,
      }),
    ]);

  const devicesOk =
    devicesRes.status === "fulfilled" && Array.isArray(devicesRes.value.data);
  const incidentsOk =
    incidentsRes.status === "fulfilled" &&
    Array.isArray(incidentsRes.value.data);
  const alertsOk =
    alertsRes.status === "fulfilled" && Array.isArray(alertsRes.value.data);
  const sessionsOk =
    sessionsRes.status === "fulfilled" && Array.isArray(sessionsRes.value.data);

  if (!devicesOk && !incidentsOk && !alertsOk && !sessionsOk) {
    const local = await invokeDesktop<Snapshot>("get_local_soc_snapshot");
    if (local) {
      return { snapshot: local, truncated: false };
    }
    return {
      snapshot: {
        devices: [],
        incidents: [],
        alerts: [],
        sessions: [],
      } satisfies Snapshot,
      truncated: false,
    };
  }

  const posture =
    postureRes.status === "fulfilled" && postureRes.value.ok
      ? ((await postureRes.value.json()) as SocPosture)
      : undefined;

  const snapshot: Snapshot = {
    devices: devicesOk ? devicesRes.value.data : [],
    incidents: incidentsOk ? incidentsRes.value.data : [],
    alerts: alertsOk ? alertsRes.value.data : [],
    sessions: sessionsOk ? sessionsRes.value.data : [],
    posture,
  };

  const truncated = [devicesRes, incidentsRes, alertsRes, sessionsRes].some(
    (result) =>
      result.status === "fulfilled" &&
      result.value.response.headers.get("x-safe-truncated") === "true",
  );
  return { snapshot, truncated };
}

export function startOfDay(date: Date, offset = 0) {
  return new Date(date.getFullYear(), date.getMonth(), date.getDate() + offset);
}

export function dailyCounts(dates: Date[], timestamps: string[]) {
  const counts = new Map<number, number>();
  for (const value of timestamps) {
    const day = startOfDay(new Date(value)).getTime();
    counts.set(day, (counts.get(day) ?? 0) + 1);
  }
  return dates.map((date) => counts.get(date.getTime()) ?? 0);
}

export function formatTime(date: string, ar: boolean) {
  return new Date(date).toLocaleString(ar ? "ar-EG-u-nu-latn" : "en-GB", {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

export function downloadReport(headers: string[], rows: string[][]) {
  const csv = [headers, ...rows]
    .map((row) =>
      row
        .map((value) => {
          const escaped = value.replaceAll('"', '""');
          const safe = /^[\s\u0000-\u001f]*[=+@-]/.test(value)
            ? "'" + escaped
            : escaped;
          return '"' + safe + '"';
        })
        .join(","),
    )
    .join("\r\n");
  const blob = new Blob(["\uFEFF" + csv], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `mulverse-safe-report-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
}
