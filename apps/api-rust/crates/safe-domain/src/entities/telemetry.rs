use super::security::{NetworkDevice, PacketCaptureSession, ZeekAlert};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Sensor {
    Endpoint,
    Gateway,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    SuspiciousConnection,
    ConfirmedMaliciousConnection,
    MaliciousExecution,
    FileHashMatch,
    ProtectedFileChange,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub device_id: Uuid,
    pub correlation_id: Uuid,
    pub observed_at: DateTime<Utc>,
    pub kind: EvidenceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sysmon_record_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Device(NetworkDevice),
    Alert(ZeekAlert),
    Session(PacketCaptureSession),
    Finding(Finding),
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    pub event_id: Uuid,
    pub payload: Observation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    Investigate,
    BlockDestination,
    RequestApproval,
    IsolateDevice,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct SysmonReference {
    pub kind: EvidenceKind,
    pub record_id: u64,
    pub observed_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
pub struct IncidentAssessment {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sysmon_records: Vec<SysmonReference>,
    pub device_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_ip: Option<String>,
    pub evidence: Vec<EvidenceKind>,
    pub sensors: Vec<Sensor>,
    pub recommendation: Recommendation,
    pub policy_version: u32,
    pub evaluated_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct Receipt {
    pub duplicate: bool,
    pub incident_id: Option<Uuid>,
}

use super::security::IncidentStatus;

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct IncidentUpdate {
    pub expected_revision: u32,
    pub status: IncidentStatus,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct IncidentChange {
    pub revision: u32,
    pub previous: IncidentStatus,
    pub status: IncidentStatus,
    pub analyst_id: Option<Uuid>,
    pub note: String,
    pub changed_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct IncidentHistory {
    pub can_manage: bool,
    pub revision: u32,
    pub changes: Vec<IncidentChange>,
    pub truncated: bool,
}
