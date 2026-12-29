use chrono::{DateTime, Duration, Utc};
use safe_domain::entities::{security::*, telemetry::*};
use std::net::IpAddr;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Principal {
    Reader,
    Analyst(Uuid),
    Responder(Uuid),
    Endpoint(Uuid),
    Gateway,
}

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub version: u32,
    pub auto_isolate: bool,
    pub retention_days: u16,
}

/// The offline deadline is fixed at the last trusted policy sync, never at restart.
#[derive(Clone, Copy)]
pub enum Connectivity {
    Online,
    Offline {
        valid_until: DateTime<Utc>,
        clock_trusted: bool,
    },
    ResyncRequired,
}

pub fn recommendation(
    evidence: &[EvidenceKind],
    policy: Policy,
    connection: Connectivity,
    now: DateTime<Utc>,
    fresh: bool,
) -> Recommendation {
    use EvidenceKind::*;
    if !evidence.contains(&ConfirmedMaliciousConnection) {
        return Recommendation::Investigate;
    }
    if !evidence.contains(&MaliciousExecution) {
        return if fresh {
            Recommendation::BlockDestination
        } else {
            Recommendation::Investigate
        };
    }
    let permitted = match connection {
        Connectivity::Online => true,
        Connectivity::Offline {
            valid_until,
            clock_trusted,
        } => clock_trusted && now < valid_until,
        Connectivity::ResyncRequired => false,
    };
    if policy.auto_isolate && permitted && fresh {
        Recommendation::IsolateDevice
    } else {
        Recommendation::RequestApproval
    }
}

fn field(s: &str) -> bool {
    !s.trim().is_empty()
        && s.len() <= 256
        && !s
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}

pub fn validate(
    event: &TelemetryEvent,
    principal: Principal,
    now: DateTime<Utc>,
    retention: u16,
) -> bool {
    if event.event_id.is_nil() {
        return false;
    }
    let (valid, at) = match &event.payload {
        Observation::Device(d) => (
            principal == Principal::Endpoint(d.id)
                && !d.id.is_nil()
                && field(&d.hostname)
                && d.ip_address.parse::<IpAddr>().is_ok()
                && field(&d.mac_address)
                && d.risk_score <= 100
                && d.os_fingerprint.as_deref().is_none_or(field),
            d.last_seen_at,
        ),
        Observation::Alert(a) => (
            principal == Principal::Gateway
                && !a.id.is_nil()
                && field(&a.uid)
                && field(&a.protocol)
                && field(&a.signature)
                && a.source_ip.parse::<IpAddr>().is_ok()
                && a.destination_ip.parse::<IpAddr>().is_ok(),
            a.detected_at,
        ),
        Observation::Session(s) => (
            principal == Principal::Gateway
                && !s.id.is_nil()
                && field(&s.interface_name)
                && field(&s.status)
                && s.bpf_filter.as_deref().is_none_or(field)
                && s.bytes_captured <= 9_007_199_254_740_991
                && s.packet_count <= 9_007_199_254_740_991,
            s.started_at,
        ),
        Observation::Finding(f) => (
            !f.device_id.is_nil()
                && !f.correlation_id.is_nil()
                && f.sysmon_record_id.is_none_or(|id| {
                    principal == Principal::Endpoint(f.device_id)
                        && (1..=9_007_199_254_740_991).contains(&id)
                })
                && f.destination_ip.as_ref().is_none_or(|ip| {
                    f.kind == EvidenceKind::ConfirmedMaliciousConnection
                        && ip
                            .parse::<IpAddr>()
                            .is_ok_and(safe_domain::entities::response::eligible_destination)
                })
                && (principal == Principal::Endpoint(f.device_id)
                    || (principal == Principal::Gateway
                        && matches!(
                            f.kind,
                            EvidenceKind::ConfirmedMaliciousConnection
                                | EvidenceKind::SuspiciousConnection
                        ))),
            f.observed_at,
        ),
    };
    valid && at <= now + Duration::seconds(30) && at > now - Duration::days(retention.into())
}

pub fn correlate(
    existing: Option<SecurityIncident>,
    finding: &Finding,
    sensor: Sensor,
    policy: Policy,
    now: DateTime<Utc>,
) -> Option<SecurityIncident> {
    use EvidenceKind::*;
    let mut incident = existing.unwrap_or_else(|| SecurityIncident {
        id: finding.correlation_id,
        title: String::new(),
        description: String::new(),
        severity: ThreatSeverity::Medium,
        status: IncidentStatus::Open,
        revision: 0,
        source: finding.device_id.to_string(),
        created_at: finding.observed_at,
        assessment: Some(IncidentAssessment {
            device_id: finding.device_id,
            evidence: vec![],
            sysmon_records: vec![],
            destination_ip: None,
            sensors: vec![],
            recommendation: Recommendation::Investigate,
            policy_version: policy.version,
            evaluated_at: now,
        }),
    });
    let assessment = incident.assessment.as_mut()?;
    if assessment.device_id != finding.device_id {
        return None;
    }
    if let Some(ip) = &finding.destination_ip {
        let canonical = ip.parse::<IpAddr>().ok()?.to_string();
        if assessment
            .destination_ip
            .as_ref()
            .is_some_and(|old| *old != canonical)
        {
            return None;
        }
        assessment.destination_ip = Some(canonical);
    }
    incident.revision = incident.revision.checked_add(1)?;
    if !assessment.evidence.contains(&finding.kind) {
        if matches!(
            incident.status,
            IncidentStatus::Resolved | IncidentStatus::FalsePositive
        ) {
            incident.status = IncidentStatus::Open;
        }
        assessment.evidence.push(finding.kind);
    }
    if let Some(record_id) = finding.sysmon_record_id
        && sensor == Sensor::Endpoint
        && !assessment
            .sysmon_records
            .iter()
            .any(|r| r.kind == finding.kind)
    {
        assessment.sysmon_records.push(SysmonReference {
            kind: finding.kind,
            record_id,
            observed_at: finding.observed_at,
        });
    }
    if !assessment.sensors.contains(&sensor) {
        assessment.sensors.push(sensor);
    }
    incident.created_at = incident.created_at.min(finding.observed_at);
    let fresh = now - incident.created_at <= Duration::minutes(10);
    assessment.recommendation = recommendation(
        &assessment.evidence,
        policy,
        Connectivity::Online,
        now,
        fresh,
    );
    assessment.evaluated_at = now;
    assessment.policy_version = policy.version;
    let connection = assessment.evidence.contains(&ConfirmedMaliciousConnection);
    let execution = assessment.evidence.contains(&MaliciousExecution);
    let (severity, title) = match (connection, execution) {
        (true, true) => (
            ThreatSeverity::Critical,
            "Malicious connection and execution",
        ),
        (true, false) => (ThreatSeverity::High, "Malicious connection"),
        (false, true) => (ThreatSeverity::High, "Malicious execution"),
        _ if assessment.evidence.contains(&FileHashMatch) => {
            (ThreatSeverity::High, "File hash match")
        }
        _ if assessment.evidence.contains(&ProtectedFileChange) => {
            (ThreatSeverity::Medium, "Protected file change")
        }
        _ => (ThreatSeverity::Medium, "Suspicious connection"),
    };
    incident.title = title.into();
    incident.description = "Sensor findings. No enforcement has been confirmed.".into();
    incident.severity = severity;
    Some(incident)
}

/// A human may close an investigation but cannot attest to technical containment.
pub fn transition(
    incident: &mut SecurityIncident,
    analyst_id: Uuid,
    update: IncidentUpdate,
    now: DateTime<Utc>,
) -> Option<IncidentChange> {
    use IncidentStatus::*;
    let previous = incident.status;
    let note = update.note.trim();
    if update.expected_revision != incident.revision
        || note.chars().count() > 500
        || note
            .chars()
            .any(|c| c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
        || (update.status != Investigating && note.is_empty())
        || !matches!(
            (previous, update.status),
            (Open, Investigating | FalsePositive)
                | (Investigating, Resolved | FalsePositive)
                | (FalsePositive | Resolved, Open)
                | (Contained, Resolved)
        )
    {
        return None;
    }
    incident.revision = incident.revision.checked_add(1)?;
    incident.status = update.status;
    Some(IncidentChange {
        revision: incident.revision,
        previous,
        status: incident.status,
        analyst_id: Some(analyst_id),
        note: note.into(),
        changed_at: now,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offline_authority_expires_and_never_extends_on_restart() {
        let now = Utc::now();
        let policy = Policy {
            version: 1,
            auto_isolate: true,
            retention_days: 7,
        };
        let evidence = [
            EvidenceKind::ConfirmedMaliciousConnection,
            EvidenceKind::MaliciousExecution,
        ];
        let deadline = now + Duration::hours(2);
        let offline = Connectivity::Offline {
            valid_until: deadline,
            clock_trusted: true,
        };
        assert_eq!(
            recommendation(&evidence, policy, offline, now + Duration::hours(1), true),
            Recommendation::IsolateDevice
        );
        for (connection, time) in [
            (offline, deadline),
            (
                Connectivity::Offline {
                    valid_until: deadline,
                    clock_trusted: false,
                },
                now,
            ),
            (Connectivity::ResyncRequired, now),
        ] {
            assert_eq!(
                recommendation(&evidence, policy, connection, time, true),
                Recommendation::RequestApproval
            );
        }
        assert_eq!(
            recommendation(&evidence, policy, Connectivity::Online, now, false),
            Recommendation::RequestApproval
        );
        assert_eq!(
            recommendation(
                &evidence,
                Policy {
                    auto_isolate: false,
                    ..policy
                },
                Connectivity::Online,
                now,
                true
            ),
            Recommendation::RequestApproval
        );
    }
}
