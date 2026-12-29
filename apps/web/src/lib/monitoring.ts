import type {
  NetworkDevice,
  PacketCaptureSession,
  SecurityIncident,
  ThreatSeverity,
  ZeekAlert,
} from "@safe/sdk";
import { api, canSendKey } from "./api/client";

export type Snapshot = {
  devices: NetworkDevice[];
  incidents: SecurityIncident[];
  alerts: ZeekAlert[];
  sessions: PacketCaptureSession[];
};

export type Section = "overview" | keyof Snapshot;
export const levels: ThreatSeverity[] = ["critical", "high", "medium", "low"];

export async function loadSnapshot(signal: AbortSignal, key: string) {
  if (!canSendKey() || !key.trim())
    throw new Error("Missing secure reader session");
  const options = {
    signal,
    throwOnError: true,
    redirect: "error",
    cache: "no-store",
    headers: { Authorization: "Bearer " + key },
  } as const;
  const [devices, incidents, alerts, sessions] = await Promise.all([
    api.listDevices(options),
    api.listIncidents(options),
    api.listZeekAlerts(options),
    api.listPcapSessions(options),
  ]);
  const snapshot = {
    devices: devices.data,
    incidents: incidents.data,
    alerts: alerts.data,
    sessions: sessions.data,
  };
  if (!Object.values(snapshot).every(Array.isArray))
    throw new Error("Unexpected response");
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

export function downloadReport(
  headers: string[],
  rows: string[][],
  demo: boolean,
) {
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
  const link = document.createElement("a");
  link.href = URL.createObjectURL(
    new Blob(["\uFEFF", csv], { type: "text/csv;charset=utf-8" }),
  );
  link.download = demo ? "mulverse-safe-demo.csv" : "mulverse-safe.csv";
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}
