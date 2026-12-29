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
}

#[derive(Clone, Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub device_id: Uuid,
    pub correlation_id: Uuid,
    pub observed_at: DateTime<Utc>,
    pub kind: EvidenceKind,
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
pub struct IncidentAssessment {
    pub device_id: Uuid,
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
