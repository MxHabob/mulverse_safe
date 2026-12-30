use chrono::{DateTime, Utc};
use safe_domain::entities::security::{ThreatSeverity, ZeekAlert};
use serde_json::Value;
use uuid::Uuid;

/// Parses a single Suricata `eve.json` or Zeek JSON log line into a normalized `ZeekAlert`.
pub fn parse_log_line(line: &str) -> Option<ZeekAlert> {
    let trimmed = line.trim();
    if trimmed.is_empty() || !trimmed.starts_with('{') {
        return None;
    }
    let val: Value = serde_json::from_str(trimmed).ok()?;
    if val.get("event_type").is_some() {
        parse_suricata_eve(&val)
    } else {
        parse_zeek_json(&val)
    }
}

/// Normalizes multi-line Suricata `eve.json` or Zeek JSON logs.
pub fn ingest_log_text(raw: &str) -> Vec<ZeekAlert> {
    raw.lines().filter_map(parse_log_line).collect()
}

fn parse_suricata_eve(val: &Value) -> Option<ZeekAlert> {
    let event_type = val.get("event_type")?.as_str()?;
    let source_ip = val
        .get("src_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0.0")
        .to_string();
    let destination_ip = val
        .get("dest_ip")
        .and_then(|v| v.as_str())
        .unwrap_or("0.0.0.0")
        .to_string();
    let destination_port = val
        .get("dest_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    let protocol = val
        .get("proto")
        .and_then(|v| v.as_str())
        .unwrap_or(event_type)
        .to_lowercase();
    let uid = val
        .get("flow_id")
        .and_then(|v| v.as_u64())
        .map(|n| n.to_string())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let detected_at = val
        .get("timestamp")
        .and_then(|v| v.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);

    if event_type == "alert" {
        let alert = val.get("alert")?;
        let signature = alert
            .get("signature")
            .and_then(|v| v.as_str())
            .unwrap_or("Suricata Alert")
            .to_string();
        let severity = match alert.get("severity").and_then(|v| v.as_u64()).unwrap_or(3) {
            1 => ThreatSeverity::Critical,
            2 => ThreatSeverity::High,
            3 => ThreatSeverity::Medium,
            _ => ThreatSeverity::Low,
        };
        return Some(ZeekAlert {
            id: Uuid::new_v4(),
            uid,
            protocol,
            source_ip,
            destination_ip,
            destination_port,
            signature,
            severity,
            detected_at,
        });
    }

    if event_type == "dns"
        && let Some(rrname) = val.pointer("/dns/rrname").and_then(|v| v.as_str())
    {
        return Some(ZeekAlert {
            id: Uuid::new_v4(),
            uid,
            protocol: "dns".to_string(),
            source_ip,
            destination_ip,
            destination_port: if destination_port == 0 {
                53
            } else {
                destination_port
            },
            signature: format!("DNS query: {rrname}"),
            severity: if rrname.len() > 64 {
                ThreatSeverity::High
            } else {
                ThreatSeverity::Low
            },
            detected_at,
        });
    }

    if event_type == "tls"
        && let Some(sni) = val.pointer("/tls/sni").and_then(|v| v.as_str())
    {
        return Some(ZeekAlert {
            id: Uuid::new_v4(),
            uid,
            protocol: "tls".to_string(),
            source_ip,
            destination_ip,
            destination_port: if destination_port == 0 {
                443
            } else {
                destination_port
            },
            signature: format!("TLS SNI: {sni}"),
            severity: ThreatSeverity::Low,
            detected_at,
        });
    }

    None
}

fn parse_zeek_json(val: &Value) -> Option<ZeekAlert> {
    let source_ip = val
        .get("id.orig_h")
        .or_else(|| val.pointer("/id/orig_h"))
        .or_else(|| val.get("src"))
        .and_then(|v| v.as_str())?
        .to_string();
    let destination_ip = val
        .get("id.resp_h")
        .or_else(|| val.pointer("/id/resp_h"))
        .or_else(|| val.get("dst"))
        .and_then(|v| v.as_str())?
        .to_string();
    let destination_port = val
        .get("id.resp_p")
        .or_else(|| val.pointer("/id/resp_p"))
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .unwrap_or(0);
    let uid = val
        .get("uid")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let protocol = val
        .get("proto")
        .and_then(|v| v.as_str())
        .unwrap_or("tcp")
        .to_lowercase();
    let signature = val
        .get("note")
        .or_else(|| val.get("msg"))
        .or_else(|| val.get("query"))
        .or_else(|| val.get("server_name"))
        .and_then(|v| v.as_str())
        .unwrap_or("Zeek Connection Observation")
        .to_string();

    let severity = if val.get("note").is_some() {
        ThreatSeverity::High
    } else {
        ThreatSeverity::Low
    };

    Some(ZeekAlert {
        id: Uuid::new_v4(),
        uid,
        protocol,
        source_ip,
        destination_ip,
        destination_port,
        signature,
        severity,
        detected_at: Utc::now(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_suricata_eve_alert_and_zeek_notice() {
        let eve = r#"{"timestamp":"2026-12-30T10:00:00Z","event_type":"alert","src_ip":"10.0.0.5","dest_ip":"198.51.100.77","dest_port":4444,"proto":"TCP","flow_id":42,"alert":{"signature":"ET MALWARE C2 Beacon","severity":1}}"#;
        let zeek = r#"{"uid":"C123","id.orig_h":"10.0.0.8","id.resp_h":"203.0.113.10","id.resp_p":22,"proto":"tcp","note":"SSH::Password_Guessing"}"#;

        let alerts = ingest_log_text(&format!("{eve}\n{zeek}"));
        assert_eq!(alerts.len(), 2);
        assert_eq!(alerts[0].severity, ThreatSeverity::Critical);
        assert_eq!(alerts[0].destination_port, 4444);
        assert_eq!(alerts[1].severity, ThreatSeverity::High);
        assert_eq!(alerts[1].signature, "SSH::Password_Guessing");
    }
}
