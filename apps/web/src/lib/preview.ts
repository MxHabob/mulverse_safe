import type { Snapshot } from "./monitoring";
import type { IncidentStatus, ThreatSeverity } from "@safe/sdk";
import { startOfDay } from "./monitoring";

// This isolated fixture never populates the connected workspace.
export function previewSnapshot(now: Date, ar: boolean): Snapshot {
  const data: Snapshot = {
    devices: [],
    incidents: [],
    alerts: [],
    sessions: [],
  };
  const cases = [
    [
      "محاولة اتصال بنطاق تصيّد",
      "Phishing domain connection",
      "رُصد اتصال بنطاق مدرج ضمن قائمة التصيّد.",
      "A connection matched a listed phishing domain.",
      "DNS",
    ],
    [
      "محاولات دخول متكرّرة",
      "Repeated sign-in attempts",
      "تجاوزت محاولات الدخول الحد المسموح خلال خمس دقائق.",
      "Sign-in attempts exceeded the five-minute threshold.",
      "SSH",
    ],
    [
      "نشاط غير معتاد على الشبكة",
      "Unusual network activity",
      "زاد عدد الاتصالات الصادرة عن النطاق المعتاد للجهاز.",
      "Outbound connections exceeded the device baseline.",
      "TCP",
    ],
    [
      "ملف مشبوه على الجهاز",
      "Suspicious file detected",
      "طلبت حماية الجهاز مراجعة ملف نُزّل مؤخرًا.",
      "Endpoint protection flagged a recent download.",
      "HTTPS",
    ],
    [
      "اتصال بخدمة غير معتمدة",
      "Unapproved service",
      "طابقت الوجهة سياسة تقييد خدمات التخزين الخارجية.",
      "The destination matched the external storage policy.",
      "TLS",
    ],
  ];
  const severity: ThreatSeverity[] = [
    "critical",
    "high",
    "medium",
    "high",
    "low",
    "medium",
    "low",
    "medium",
    "low",
    "medium",
    "low",
    "high",
    "medium",
    "low",
    "low",
    "low",
  ];
  const statuses: IncidentStatus[] = [
    "contained",
    "investigating",
    "open",
    "resolved",
    "contained",
    "contained",
    "resolved",
  ];
  const traffic = [32, 54, 38, 66, 45, 72, 57, 36, 44, 32, 69, 40, 55, 39];
  const incidents = [9, 19, 12, 26, 15, 32, 21, 15, 10, 16, 25, 16, 13, 18];
  const machines = ["FIN-PC", "SRV", "HR-LAP", "OPS-PC", "MKT-MAC"];
  for (let day = 0; day < 60; day++) {
    const index = (6 - day + 70) % 14;
    const start = startOfDay(now, -day).getTime();
    const end = day === 0 ? now.getTime() : startOfDay(now, 1 - day).getTime();
    const stamp = (position: number, count: number) =>
      new Date(end - ((end - start) * (position + 0.1)) / count).toISOString();
    const count = [24, 16, 22, 14, 20, 15, 17][day] ?? (day < 14 ? 16 : 14);
    for (let i = 0; i < count; i++) {
      const id = data.devices.length;
      data.devices.push({
        id: String(id),
        hostname: machines[id % 5] + "-" + String(id + 1).padStart(2, "0"),
        ip_address: "10.10." + Math.floor(id / 250) + "." + ((id % 250) + 1),
        mac_address:
          "02:00:00:00:" +
          Math.floor(id / 256)
            .toString(16)
            .padStart(2, "0") +
          ":" +
          (id % 256).toString(16).padStart(2, "0"),
        os_fingerprint: ["Windows", "Linux", "macOS"][id % 3],
        risk_score: (id * 17 + 24) % 100,
        last_seen_at: stamp(i, count),
      });
    }
    for (let i = 0; i < traffic[index]; i++) {
      const id = data.alerts.length;
      const device = data.devices[data.devices.length - count + (i % count)];
      const entry = cases[id % cases.length];
      const at = stamp(i, traffic[index]);
      const level = severity[id % severity.length];
      const title = entry[ar ? 0 : 1];
      data.alerts.push({
        id: "ALT-" + (9000 - id),
        uid: "Z-" + id,
        protocol: entry[4],
        detected_at: at,
        signature: title,
        severity: level,
        source_ip: device.ip_address,
        destination_ip: "198.51.100." + ((id % 200) + 1),
        destination_port: [53, 22, 8080, 443, 443][id % 5],
      });
      if (i < incidents[index]) {
        const n = data.incidents.length;
        data.incidents.push({
          id: "INC-" + (4082 - n),
          source: device.hostname,
          status: statuses[n % statuses.length],
          created_at: at,
          title,
          description: entry[ar ? 2 : 3],
          severity: level,
        });
      }
    }
    data.sessions.push({
      id: "PCAP-" + (840 - day),
      interface_name: "eth" + (day % 2),
      started_at: stamp(1, 2),
      status: "completed",
      bytes_captured: traffic[index] * 61220,
      packet_count: traffic[index] * 52,
      bpf_filter: "tcp",
    });
  }
  return data;
}
