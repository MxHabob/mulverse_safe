import type {
  NetworkDevice,
  PacketCaptureSession,
  SecurityIncident,
  ThreatSeverity,
  ZeekAlert,
} from "@safe/sdk";
import { api, apiUrl, invokeDesktop } from "./api/client";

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
  | "sessions"
  | "policies"
  | "compliance"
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
    case "sessions":
    case "policies":
    case "compliance":
    case "settings":
      return seg;
    default:
      return "overview";
  }
}

export const levels: ThreatSeverity[] = ["critical", "high", "medium", "low"];

export async function loadSnapshot(signal: AbortSignal, authToken = "") {
  if (!authToken.trim()) {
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
    headers: { Authorization: "Bearer " + authToken },
  } as const;

  const [devices, incidents, alerts, sessions, postureRes] = await Promise.all([
    api.listDevices(options),
    api.listIncidents(options),
    api.listZeekAlerts(options),
    api.listPcapSessions(options),
    fetch(`${apiUrl}/api/v1/desktop/posture`, {
      signal,
      headers: { Authorization: "Bearer " + authToken },
    }),
  ]);

  const posture = postureRes.ok
    ? ((await postureRes.json()) as SocPosture)
    : undefined;

  const snapshot: Snapshot = {
    devices: devices.data,
    incidents: incidents.data,
    alerts: alerts.data,
    sessions: sessions.data,
    posture,
  };

  if (
    ![devices.data, incidents.data, alerts.data, sessions.data].every(
      Array.isArray,
    )
  ) {
    throw new Error("Unexpected response");
  }

  const truncated = [devices, incidents, alerts, sessions].some(
    (result) => result.response.headers.get("x-safe-truncated") === "true",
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
