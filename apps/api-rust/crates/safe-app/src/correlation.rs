use chrono::Utc;
use safe_domain::entities::security::{
    IncidentStatus, PacketCaptureSession, SecurityIncident, ThreatSeverity, ZeekAlert,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorrelationRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub protocol: Option<String>,
    pub min_severity: ThreatSeverity,
    pub min_alert_count: usize,
    pub action: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PcapUploadSummary {
    pub session: PacketCaptureSession,
    pub alerts: Vec<ZeekAlert>,
    pub incidents: Vec<SecurityIncident>,
}

pub fn default_soc_rules() -> Vec<CorrelationRule> {
    vec![
        CorrelationRule {
            id: "c2-beacon".into(),
            name: "C2 / High-Risk Outbound Beaconing".into(),
            enabled: true,
            protocol: None,
            min_severity: ThreatSeverity::High,
            min_alert_count: 1,
            action: "block_destination".into(),
            description: "Correlates high or critical network alerts into actionable C2 containment incidents.".into(),
        },
        CorrelationRule {
            id: "ssh-bruteforce".into(),
            name: "SSH / Remote Auth Brute Force".into(),
            enabled: true,
            protocol: Some("tcp".into()),
            min_severity: ThreatSeverity::Medium,
            min_alert_count: 3,
            action: "block_source".into(),
            description: "Triggers when multiple medium+ TCP alerts originate from or target remote management ports.".into(),
        },
        CorrelationRule {
            id: "dns-anomaly".into(),
            name: "DNS Tunneling / Long Query Anomaly".into(),
            enabled: true,
            protocol: Some("dns".into()),
            min_severity: ThreatSeverity::Medium,
            min_alert_count: 2,
            action: "investigate".into(),
            description: "Correlates suspicious DNS queries or high-entropy subdomain bursts.".into(),
        },
    ]
}

fn severity_rank(sev: ThreatSeverity) -> u8 {
    match sev {
        ThreatSeverity::Low => 1,
        ThreatSeverity::Medium => 2,
        ThreatSeverity::High => 3,
        ThreatSeverity::Critical => 4,
    }
}

/// Evaluates normalized network alerts against dynamic SOC correlation rules
/// and emits grouped `SecurityIncident`s.
pub fn correlate_alerts(alerts: &[ZeekAlert], rules: &[CorrelationRule]) -> Vec<SecurityIncident> {
    let now = Utc::now();
    let mut incidents = Vec::new();

    for rule in rules.iter().filter(|r| r.enabled) {
        let min_rank = severity_rank(rule.min_severity);
        let mut grouped: HashMap<(String, String), Vec<&ZeekAlert>> = HashMap::new();

        for alert in alerts {
            if severity_rank(alert.severity) < min_rank {
                continue;
            }
            if let Some(ref proto) = rule.protocol
                && !alert.protocol.eq_ignore_ascii_case(proto)
            {
                continue;
            }
            grouped
                .entry((alert.source_ip.clone(), alert.destination_ip.clone()))
                .or_default()
                .push(alert);
        }

        for ((src, dst), matched) in grouped {
            if matched.len() < rule.min_alert_count.max(1) {
                continue;
            }
            let max_sev = matched
                .iter()
                .map(|a| a.severity)
                .max_by_key(|s| severity_rank(*s))
                .unwrap_or(rule.min_severity);

            let first_sig = matched
                .first()
                .map(|a| a.signature.as_str())
                .unwrap_or("Correlated Anomaly");

            incidents.push(SecurityIncident {
                id: Uuid::new_v4(),
                title: format!("{}: {} -> {}", rule.name, src, dst),
                description: format!(
                    "{} ({} correlated alerts; sample: {})",
                    rule.description,
                    matched.len(),
                    first_sig
                ),
                severity: max_sev,
                status: IncidentStatus::Open,
                revision: 1,
                source: format!("soc-rule:{}", rule.id),
                created_at: now,
                assessment: None,
            });
        }
    }

    incidents
}

/// Pure-Rust PCAP inspection usable by both `safe-server` upload API and `apps/desktop`.
pub fn inspect_pcap_for_soc(
    bytes: &[u8],
    interface_name: &str,
    rules: &[CorrelationRule],
) -> Result<PcapUploadSummary, &'static str> {
    if bytes.len() < 24 {
        return Err("PCAP header too short");
    }
    let magic = u32::from_le_bytes(bytes[0..4].try_into().map_err(|_| "Bad magic")?);
    let little_endian = match magic {
        0xa1b2c3d4 | 0xa1b23c4d => true,
        0xd4c3b2a1 | 0x4d3cb2a1 => false,
        _ => return Err("Unsupported PCAP magic header"),
    };

    let read_u32 = |slice: &[u8]| -> u32 {
        let arr: [u8; 4] = slice.try_into().unwrap_or([0; 4]);
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };

    let mut offset = 24usize;
    let mut packet_count = 0u64;
    let mut bytes_captured = 0u64;
    let mut flow_counts: HashMap<(String, String, u16, &'static str), u64> = HashMap::new();

    while offset + 16 <= bytes.len() {
        let incl_len = read_u32(&bytes[offset + 8..offset + 12]) as usize;
        offset += 16;
        if incl_len > 65_535 || offset + incl_len > bytes.len() {
            break;
        }
        let pkt = &bytes[offset..offset + incl_len];
        offset += incl_len;
        packet_count += 1;
        bytes_captured += incl_len as u64;

        if pkt.len() >= 34 && pkt[12] == 0x08 && pkt[13] == 0x00 {
            let ihl = ((pkt[14] & 0x0f) as usize) * 4;
            let proto = pkt[23];
            if ihl >= 20 && pkt.len() >= 14 + ihl + 4 {
                let src = Ipv4Addr::new(pkt[26], pkt[27], pkt[28], pkt[29]).to_string();
                let dst = Ipv4Addr::new(pkt[30], pkt[31], pkt[32], pkt[33]).to_string();
                let l4 = &pkt[14 + ihl..];
                let dport = u16::from_be_bytes([l4[2], l4[3]]);
                let proto_name = match proto {
                    6 => "tcp",
                    17 => "udp",
                    _ => "ip",
                };
                *flow_counts
                    .entry((src, dst, dport, proto_name))
                    .or_insert(0) += 1;
            }
        }
    }

    let now = Utc::now();
    let mut alerts = Vec::new();
    for ((src, dst, dport, proto), count) in flow_counts {
        let suspicious_port = matches!(dport, 23 | 445 | 3389 | 4444 | 5555 | 6667 | 31337);
        if suspicious_port || count >= 50 {
            alerts.push(ZeekAlert {
                id: Uuid::new_v4(),
                uid: Uuid::new_v4().to_string(),
                protocol: proto.to_string(),
                source_ip: src,
                destination_ip: dst,
                destination_port: dport,
                signature: if suspicious_port {
                    format!("Suspicious port {dport}/{proto} ({count} pkts)")
                } else {
                    format!("High-volume flow port {dport}/{proto} ({count} pkts)")
                },
                severity: if matches!(dport, 4444 | 31337) {
                    ThreatSeverity::High
                } else {
                    ThreatSeverity::Medium
                },
                detected_at: now,
            });
        }
    }

    let incidents = correlate_alerts(&alerts, rules);
    Ok(PcapUploadSummary {
        session: PacketCaptureSession {
            id: Uuid::new_v4(),
            interface_name: interface_name.to_string(),
            bpf_filter: None,
            packet_count,
            bytes_captured,
            status: "completed".to_string(),
            started_at: now,
        },
        alerts,
        incidents,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_high_severity_alerts_into_incidents() {
        let alerts = vec![ZeekAlert {
            id: Uuid::new_v4(),
            uid: "u1".into(),
            protocol: "tcp".into(),
            source_ip: "10.0.0.5".into(),
            destination_ip: "198.51.100.1".into(),
            destination_port: 4444,
            signature: "ET MALWARE C2".into(),
            severity: ThreatSeverity::High,
            detected_at: Utc::now(),
        }];
        let incidents = correlate_alerts(&alerts, &default_soc_rules());
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0].severity, ThreatSeverity::High);
    }
}
