use chrono::Utc;
use safe_domain::entities::security::{
    IncidentStatus, PacketCaptureSession, SecurityIncident, ThreatSeverity, ZeekAlert,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};
use uuid::Uuid;

fn default_window_seconds() -> i64 {
    300
}

fn default_ttl_seconds() -> i64 {
    900
}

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
    #[serde(default = "default_window_seconds")]
    pub window_seconds: i64,
    #[serde(default)]
    pub auto_respond: bool,
    #[serde(default = "default_ttl_seconds")]
    pub ttl_seconds: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutonomousAction {
    BlockSource,
    BlockDestination,
    IsolateDevice,
    Investigate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutonomousDecision {
    pub id: Uuid,
    pub rule_id: String,
    pub rule_name: String,
    pub action: AutonomousAction,
    pub target_ip: String,
    pub severity: ThreatSeverity,
    pub risk_score: u8,
    pub matched_alerts: usize,
    pub ttl_seconds: i64,
    pub guardrail_blocked: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleEffectiveness {
    pub rule_id: String,
    pub confirmed_hits: u64,
    pub false_positives: u64,
    pub precision: f64,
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
            window_seconds: 300,
            auto_respond: true,
            ttl_seconds: 1800,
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
            window_seconds: 120,
            auto_respond: true,
            ttl_seconds: 900,
        },
        CorrelationRule {
            id: "port-scan".into(),
            name: "Multi-Port Reconnaissance Scan".into(),
            enabled: true,
            protocol: Some("tcp".into()),
            min_severity: ThreatSeverity::Low,
            min_alert_count: 5,
            action: "block_source".into(),
            description: "Detects rapid port-scanning bursts across multiple destination ports within a short window.".into(),
            window_seconds: 60,
            auto_respond: true,
            ttl_seconds: 600,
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
            window_seconds: 300,
            auto_respond: false,
            ttl_seconds: 0,
        },
        CorrelationRule {
            id: "lateral-smb".into(),
            name: "Lateral Movement / SMB Exploitation".into(),
            enabled: true,
            protocol: Some("smb".into()),
            min_severity: ThreatSeverity::High,
            min_alert_count: 1,
            action: "isolate".into(),
            description: "Correlates high-risk SMB/lateral movement signatures for immediate host containment.".into(),
            window_seconds: 180,
            auto_respond: true,
            ttl_seconds: 900,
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

pub fn is_protected_ip(raw: &str, safe_ips: &[IpAddr]) -> bool {
    let Ok(ip) = raw.parse::<IpAddr>() else {
        return true;
    };
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return true;
    }
    if let IpAddr::V4(v4) = ip
        && v4.is_link_local()
    {
        return true;
    }
    safe_ips.contains(&ip)
}

fn parse_action(action: &str) -> AutonomousAction {
    match action {
        "block_source" => AutonomousAction::BlockSource,
        "block_destination" => AutonomousAction::BlockDestination,
        "isolate" => AutonomousAction::IsolateDevice,
        _ => AutonomousAction::Investigate,
    }
}

/// Evaluates normalized alerts against autonomous SOAR playbook rules with
/// time-window filtering and safe-list guardrails (inspired by Radar & Malcolm).
pub fn evaluate_autonomous_playbook(
    alerts: &[ZeekAlert],
    rules: &[CorrelationRule],
    safe_ips: &[IpAddr],
) -> Vec<AutonomousDecision> {
    let now = Utc::now();
    let mut decisions = Vec::new();
    let mut seen_targets: HashSet<(String, String)> = HashSet::new();

    for rule in rules.iter().filter(|r| r.enabled) {
        let min_rank = severity_rank(rule.min_severity);
        let cutoff = now - chrono::Duration::seconds(rule.window_seconds.max(10));
        let mut grouped: HashMap<(String, String), Vec<&ZeekAlert>> = HashMap::new();

        for alert in alerts {
            if alert.detected_at < cutoff {
                continue;
            }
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

            let action = if rule.auto_respond {
                parse_action(&rule.action)
            } else {
                AutonomousAction::Investigate
            };

            let target_ip = match action {
                AutonomousAction::BlockSource => src.clone(),
                AutonomousAction::BlockDestination => dst.clone(),
                AutonomousAction::IsolateDevice | AutonomousAction::Investigate => src.clone(),
            };

            if !seen_targets.insert((rule.id.clone(), target_ip.clone())) {
                continue;
            }

            let guardrail_blocked = matches!(
                action,
                AutonomousAction::BlockSource
                    | AutonomousAction::BlockDestination
                    | AutonomousAction::IsolateDevice
            ) && is_protected_ip(&target_ip, safe_ips);

            let base_risk = match max_sev {
                ThreatSeverity::Low => 30u8,
                ThreatSeverity::Medium => 55u8,
                ThreatSeverity::High => 80u8,
                ThreatSeverity::Critical => 95u8,
            };
            let bonus = ((matched.len().saturating_sub(1)) * 5).min(15) as u8;
            let risk_score = base_risk.saturating_add(bonus).min(100);

            let reason = if guardrail_blocked {
                format!(
                    "Autonomous containment suppressed by safe-list guardrail for protected IP {target_ip}"
                )
            } else {
                format!(
                    "Matched {} alert(s) within {}s window (risk {risk_score}/100)",
                    matched.len(),
                    rule.window_seconds
                )
            };

            decisions.push(AutonomousDecision {
                id: Uuid::new_v4(),
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                action,
                target_ip,
                severity: max_sev,
                risk_score,
                matched_alerts: matched.len(),
                ttl_seconds: rule.ttl_seconds,
                guardrail_blocked,
                reason,
            });
        }
    }

    decisions
}

pub fn compute_rule_effectiveness(
    rule_id: &str,
    confirmed_hits: u64,
    false_positives: u64,
) -> RuleEffectiveness {
    let total = confirmed_hits + false_positives;
    let precision = if total == 0 {
        1.0
    } else {
        confirmed_hits as f64 / total as f64
    };
    RuleEffectiveness {
        rule_id: rule_id.to_string(),
        confirmed_hits,
        false_positives,
        precision,
    }
}

fn deterministic_incident_id(rule_id: &str, src: &str, dst: &str, bucket: i64) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(b"mulverse-safe|soc-incident|");
    hasher.update(rule_id.as_bytes());
    hasher.update(b"|");
    hasher.update(src.as_bytes());
    hasher.update(b"|");
    hasher.update(dst.as_bytes());
    hasher.update(b"|");
    hasher.update(bucket.to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 and variant 1 bits.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

/// Evaluates normalized network alerts against dynamic SOC correlation rules
/// and emits grouped `SecurityIncident`s within each rule's `window_seconds`.
pub fn correlate_alerts(alerts: &[ZeekAlert], rules: &[CorrelationRule]) -> Vec<SecurityIncident> {
    let now = Utc::now();
    let mut incidents = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();

    for rule in rules.iter().filter(|r| r.enabled) {
        let window_secs = rule.window_seconds.max(1);
        let cutoff = now - chrono::Duration::seconds(window_secs);
        let bucket = now.timestamp().div_euclid(window_secs);
        let min_rank = severity_rank(rule.min_severity);
        let mut grouped: HashMap<(String, String), Vec<&ZeekAlert>> = HashMap::new();

        for alert in alerts {
            if alert.detected_at < cutoff {
                continue;
            }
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
            if !seen.insert((rule.id.clone(), src.clone(), dst.clone())) {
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
                id: deterministic_incident_id(&rule.id, &src, &dst, bucket),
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

    #[test]
    fn autonomous_playbook_respects_guardrails_and_emits_block_decisions() {
        let now = Utc::now();
        let safe_ip: IpAddr = "203.0.113.10".parse().unwrap();
        let alerts = vec![
            ZeekAlert {
                id: Uuid::new_v4(),
                uid: "u1".into(),
                protocol: "tcp".into(),
                source_ip: "10.0.0.5".into(),
                destination_ip: "198.51.100.77".into(),
                destination_port: 4444,
                signature: "ET MALWARE C2 Beacon".into(),
                severity: ThreatSeverity::Critical,
                detected_at: now,
            },
            ZeekAlert {
                id: Uuid::new_v4(),
                uid: "u2".into(),
                protocol: "tcp".into(),
                source_ip: "10.0.0.5".into(),
                destination_ip: "203.0.113.10".into(),
                destination_port: 443,
                signature: "Protected management IP false alarm".into(),
                severity: ThreatSeverity::High,
                detected_at: now,
            },
        ];

        let decisions = evaluate_autonomous_playbook(&alerts, &default_soc_rules(), &[safe_ip]);
        let external = decisions
            .iter()
            .find(|d| d.target_ip == "198.51.100.77")
            .expect("external C2 destination decision");
        assert_eq!(external.action, AutonomousAction::BlockDestination);
        assert!(!external.guardrail_blocked);
        assert!(external.risk_score >= 95);

        let protected = decisions
            .iter()
            .find(|d| d.target_ip == "203.0.113.10")
            .expect("protected IP decision");
        assert!(protected.guardrail_blocked);
        assert!(is_protected_ip("127.0.0.1", &[]));
    }

    #[test]
    fn rule_effectiveness_computes_precision() {
        let eff = compute_rule_effectiveness("c2-beacon", 9, 1);
        assert!((eff.precision - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn correlate_alerts_enforces_window_seconds_and_deterministic_dedupe() {
        let now = Utc::now();
        let rules = vec![CorrelationRule {
            id: "test-c2".into(),
            name: "Test C2".into(),
            enabled: true,
            protocol: Some("tcp".into()),
            min_severity: ThreatSeverity::High,
            min_alert_count: 1,
            action: "alert".into(),
            description: "Windowed test".into(),
            window_seconds: 300,
            auto_respond: false,
            ttl_seconds: 900,
        }];

        let stale = ZeekAlert {
            id: Uuid::new_v4(),
            uid: "stale".into(),
            protocol: "tcp".into(),
            source_ip: "10.0.0.1".into(),
            destination_ip: "198.51.100.1".into(),
            destination_port: 4444,
            signature: "Old alert".into(),
            severity: ThreatSeverity::High,
            detected_at: now - chrono::Duration::seconds(600),
        };
        assert!(correlate_alerts(&[stale], &rules).is_empty());

        let fresh = ZeekAlert {
            id: Uuid::new_v4(),
            uid: "fresh".into(),
            protocol: "tcp".into(),
            source_ip: "10.0.0.2".into(),
            destination_ip: "198.51.100.2".into(),
            destination_port: 4444,
            signature: "Fresh alert".into(),
            severity: ThreatSeverity::High,
            detected_at: now - chrono::Duration::seconds(30),
        };
        let first = correlate_alerts(std::slice::from_ref(&fresh), &rules);
        let second = correlate_alerts(std::slice::from_ref(&fresh), &rules);
        assert_eq!(first.len(), 1);
        assert_eq!(second.len(), 1);
        assert_eq!(first[0].id, second[0].id);
    }
}
