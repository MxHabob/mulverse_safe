import type { ThreatSeverity, ZeekAlert } from "@safe/sdk";

export type GeoPoint = {
  lat: number;
  lon: number;
  label: string;
  country_code: string;
  is_private: boolean;
};

export type AttackMapFlow = {
  id: string;
  source_ip: string;
  destination_ip: string;
  destination_port: number;
  protocol: string;
  signature: string;
  severity: ThreatSeverity;
  detected_at: string;
  source_geo: GeoPoint;
  destination_geo: GeoPoint;
};

export type AttackMapResponse = {
  simulation_mode: boolean;
  geoip_loaded: boolean;
  hq: GeoPoint;
  flows: AttackMapFlow[];
  counts_by_severity: Record<string, number>;
};

export const DEFAULT_HQ_GEO: GeoPoint = {
  lat: 24.7136,
  lon: 46.6753,
  label: "HQ / LAN",
  country_code: "SA",
  is_private: true,
};

export function projectEquirectangular(
  lat: number,
  lon: number,
  width: number,
  height: number,
): { x: number; y: number } {
  const clampedLat = Math.max(-85, Math.min(85, lat));
  const clampedLon = Math.max(-180, Math.min(180, lon));
  return {
    x: ((clampedLon + 180) / 360) * width,
    y: ((90 - clampedLat) / 180) * height,
  };
}

export function computeArcControlPoint(
  p1: { x: number; y: number },
  p2: { x: number; y: number },
): { x: number; y: number } {
  const mx = (p1.x + p2.x) / 2;
  const my = (p1.y + p2.y) / 2;
  const dx = p2.x - p1.x;
  const dy = p2.y - p1.y;
  const dist = Math.hypot(dx, dy);
  const lift = Math.min(150, Math.max(24, dist * 0.28));
  return { x: mx, y: Math.max(12, my - lift) };
}

export function severityColor(severity: ThreatSeverity): string {
  switch (severity) {
    case "critical":
      return "#ef4444";
    case "high":
      return "#f97316";
    case "medium":
      return "#eab308";
    default:
      return "#38bdf8";
  }
}

function isPrivateOrLoopbackIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
  return false;
}

export function classifyClientIpGeo(
  rawIp: string,
  hq: GeoPoint = DEFAULT_HQ_GEO,
): GeoPoint {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) return { ...hq };
  if (
    ip === "::1" ||
    ip === "::" ||
    ip.startsWith("fe80:") ||
    ip.startsWith("fc") ||
    ip.startsWith("fd") ||
    ip === "localhost"
  ) {
    return { ...hq };
  }
  if (ip.includes(":")) {
    return {
      lat: 30.0,
      lon: 15.0,
      label: "Global IPv6",
      country_code: "IP6",
      is_private: false,
    };
  }
  const parts = ip.split(".").map((n) => Number.parseInt(n, 10));
  if (
    parts.length !== 4 ||
    parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)
  ) {
    return { ...hq };
  }
  if (isPrivateOrLoopbackIpv4(parts)) {
    return { ...hq };
  }
  const first = parts[0] ?? 0;
  const apnic = new Set([
    1, 14, 27, 36, 39, 42, 49, 101, 103, 106, 133, 150, 153, 163, 175, 180, 182,
    183, 202, 203, 210, 211,
  ]);
  const ripe = new Set([
    2, 5, 25, 31, 37, 46, 51, 53, 57, 62, 109, 141, 145, 151, 176, 178, 185,
    188, 212, 213, 217,
  ]);
  const afrinic = new Set([41, 102, 105, 154, 196, 197]);
  const lacnic = new Set([177, 179, 181, 186, 187, 200, 201]);

  if (
    apnic.has(first) ||
    (first >= 58 && first <= 61) ||
    (first >= 110 && first <= 126) ||
    (first >= 218 && first <= 223)
  ) {
    return {
      lat: 22.3,
      lon: 114.2,
      label: "APNIC Region",
      country_code: "RIR",
      is_private: false,
    };
  }
  if (
    ripe.has(first) ||
    (first >= 77 && first <= 95) ||
    (first >= 193 && first <= 195)
  ) {
    return {
      lat: 48.8,
      lon: 18.0,
      label: "RIPE NCC Region",
      country_code: "RIR",
      is_private: false,
    };
  }
  if (afrinic.has(first)) {
    return {
      lat: 6.5,
      lon: 19.0,
      label: "AFRINIC Region",
      country_code: "RIR",
      is_private: false,
    };
  }
  if (lacnic.has(first) || (first >= 189 && first <= 191)) {
    return {
      lat: -14.2,
      lon: -51.9,
      label: "LACNIC Region",
      country_code: "RIR",
      is_private: false,
    };
  }
  return {
    lat: 39.8,
    lon: -98.5,
    label: "ARIN Region",
    country_code: "RIR",
    is_private: false,
  };
}

export function alertsToAttackFlows(
  alerts: ZeekAlert[],
  hq: GeoPoint = DEFAULT_HQ_GEO,
  limit = 80,
): AttackMapFlow[] {
  return [...alerts]
    .sort((a, b) => Date.parse(b.detected_at) - Date.parse(a.detected_at))
    .slice(0, limit)
    .map((alert) => ({
      id: alert.id,
      source_ip: alert.source_ip,
      destination_ip: alert.destination_ip,
      destination_port: alert.destination_port,
      protocol: alert.protocol,
      signature: alert.signature,
      severity: alert.severity,
      detected_at: alert.detected_at,
      source_geo: classifyClientIpGeo(alert.source_ip, hq),
      destination_geo: classifyClientIpGeo(alert.destination_ip, hq),
    }));
}

export function buildDemoAttackFlows(
  hq: GeoPoint = DEFAULT_HQ_GEO,
): AttackMapFlow[] {
  const now = Date.now();
  const samples: Array<{
    id: string;
    source_ip: string;
    port: number;
    protocol: string;
    signature: string;
    severity: ThreatSeverity;
    geo: GeoPoint;
  }> = [
    {
      id: "demo-1",
      source_ip: "185.220.101.4",
      port: 443,
      protocol: "TLS",
      signature: "ET MALWARE Suspected C2 Beacon (Demo)",
      severity: "critical",
      geo: {
        lat: 50.11,
        lon: 8.68,
        label: "Frankfurt (Demo)",
        country_code: "DE",
        is_private: false,
      },
    },
    {
      id: "demo-2",
      source_ip: "45.146.164.110",
      port: 22,
      protocol: "SSH",
      signature: "ET SCAN SSH Brute Force Attempt (Demo)",
      severity: "high",
      geo: {
        lat: 55.75,
        lon: 37.61,
        label: "Moscow (Demo)",
        country_code: "RU",
        is_private: false,
      },
    },
    {
      id: "demo-3",
      source_ip: "103.21.244.12",
      port: 8443,
      protocol: "HTTP",
      signature: "Phishing Credential Harvest Probe (Demo)",
      severity: "high",
      geo: {
        lat: 1.35,
        lon: 103.82,
        label: "Singapore (Demo)",
        country_code: "SG",
        is_private: false,
      },
    },
    {
      id: "demo-4",
      source_ip: "198.51.100.77",
      port: 3389,
      protocol: "RDP",
      signature: "Exposed RDP Login Sweep (Demo)",
      severity: "critical",
      geo: {
        lat: 37.77,
        lon: -122.41,
        label: "San Francisco (Demo)",
        country_code: "US",
        is_private: false,
      },
    },
    {
      id: "demo-5",
      source_ip: "197.210.44.8",
      port: 53,
      protocol: "DNS",
      signature: "High-Entropy DGA Query Burst (Demo)",
      severity: "medium",
      geo: {
        lat: 6.52,
        lon: 3.37,
        label: "Lagos (Demo)",
        country_code: "NG",
        is_private: false,
      },
    },
    {
      id: "demo-6",
      source_ip: "200.147.35.91",
      port: 80,
      protocol: "HTTP",
      signature: "Automated Vulnerability Scanner (Demo)",
      severity: "low",
      geo: {
        lat: -23.55,
        lon: -46.63,
        label: "São Paulo (Demo)",
        country_code: "BR",
        is_private: false,
      },
    },
  ];
  return samples.map((s, idx) => ({
    id: s.id,
    source_ip: s.source_ip,
    destination_ip: "10.0.10.25",
    destination_port: s.port,
    protocol: s.protocol,
    signature: s.signature,
    severity: s.severity,
    detected_at: new Date(now - idx * 45_000).toISOString(),
    source_geo: s.geo,
    destination_geo: { ...hq },
  }));
}
