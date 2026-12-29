use super::{
    security::{IncidentStatus, SecurityIncident},
    telemetry::EvidenceKind,
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use utoipa::ToSchema;
use uuid::Uuid;

pub const MAX_LEASE_SECONDS: i64 = 300;

pub fn eligible_destination(ip: IpAddr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && match ip {
            IpAddr::V4(v) => !v.is_broadcast() && !v.is_link_local() && v.octets()[0] != 0,
            IpAddr::V6(v) => !v.is_unicast_link_local() && v.to_ipv4().is_none(),
        }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    BlockIp,
    Isolate,
    Release,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Simulated,
    FiltersInstalled,
    Released,
    Rejected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Acknowledgement {
    pub command_id: Uuid,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ActionRequest {
    pub action: Action,
    pub expected_revision: u32,
    pub previous_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub id: Uuid,
    pub incident_id: Uuid,
    pub action: Action,
    pub destination_ip: Option<String>,
    pub requested_by: Option<Uuid>,
    pub policy_version: u32,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ActionRecord {
    pub command: Command,
    pub outcome: Option<Outcome>,
    pub reported_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum AgentMode {
    Simulate,
    Enforce,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Collector {
    Sysmon,
    Linux,
    Macos,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DetectionHealth {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collector: Option<Collector>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scan_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub partial: Option<bool>,
    pub subscribed: bool,
    pub last_process_at: Option<DateTime<Utc>>,
    pub last_connection_at: Option<DateTime<Utc>>,
    pub last_file_at: Option<DateTime<Utc>>,
    pub missing_hashes: u32,
    pub errors: u32,
    pub pending: u32,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct AgentContact {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Uuid>,
    pub last_seen_at: DateTime<Utc>,
    pub mode: Option<AgentMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection: Option<DetectionHealth>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ResponsePanel {
    pub contact: Option<AgentContact>,
    pub enabled: bool,
    pub available: Vec<Action>,
    pub records: Vec<ActionRecord>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SyncRequest {
    pub mode: Option<AgentMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detection: Option<DetectionHealth>,
    pub nonce: Uuid,
    pub acknowledgement: Option<Acknowledgement>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DevicePolicy {
    pub organization_id: Uuid,
    pub device_id: Uuid,
    pub nonce: Uuid,
    pub issued_at: DateTime<Utc>,
    pub version: u32,
    pub command: Option<Command>,
}
impl DevicePolicy {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut bytes = b"Mulverse Safe/endpoint/v1\0".to_vec();
        serde_json::to_writer(&mut bytes, self).expect("serializable policy");
        bytes
    }
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicy {
    pub policy: DevicePolicy,
    pub signature: String,
}

pub fn available_actions(
    incident: &SecurityIncident,
    latest: Option<&Command>,
    version: u32,
    now: DateTime<Utc>,
) -> Vec<Action> {
    if let Some(cmd) = latest.filter(|c| c.expires_at > now && c.action != Action::Release) {
        return if cmd.incident_id == incident.id {
            vec![Action::Release]
        } else {
            vec![]
        };
    }
    let Some(a) = &incident.assessment else {
        return vec![];
    };
    if !matches!(
        incident.status,
        IncidentStatus::Open | IncidentStatus::Investigating
    ) || a.policy_version != version
        || now - incident.created_at > Duration::minutes(10)
        || incident.created_at > now
        || !a
            .evidence
            .contains(&EvidenceKind::ConfirmedMaliciousConnection)
    {
        return vec![];
    }
    let mut actions = vec![];
    if a.destination_ip
        .as_deref()
        .and_then(|v| v.parse().ok())
        .is_some_and(eligible_destination)
    {
        actions.push(Action::BlockIp);
    }
    if a.evidence.contains(&EvidenceKind::MaliciousExecution) {
        actions.push(Action::Isolate);
    }
    actions
}
