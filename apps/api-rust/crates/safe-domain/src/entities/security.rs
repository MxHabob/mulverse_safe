use super::telemetry::IncidentAssessment;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum IncidentStatus {
    Open,
    Investigating,
    Contained,
    Resolved,
    FalsePositive,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NetworkDevice {
    pub id: Uuid,
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub os_fingerprint: Option<String>,
    pub risk_score: u8,
    pub last_seen_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ZeekAlert {
    pub id: Uuid,
    pub uid: String,
    pub protocol: String,
    pub source_ip: String,
    pub destination_ip: String,
    pub destination_port: u16,
    pub signature: String,
    pub severity: ThreatSeverity,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct PacketCaptureSession {
    pub id: Uuid,
    pub interface_name: String,
    pub bpf_filter: Option<String>,
    pub packet_count: u64,
    pub bytes_captured: u64,
    pub status: String,
    pub started_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SecurityIncident {
    pub id: Uuid,
    pub title: String,
    pub description: String,
    pub severity: ThreatSeverity,
    pub status: IncidentStatus,
    #[serde(default)]
    pub revision: u32,
    pub source: String,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assessment: Option<IncidentAssessment>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ScamAnalysisResult {
    pub id: Uuid,
    pub channel: String,
    pub risk_score: u8,
    pub severity: ThreatSeverity,
    pub verdict: ReviewVerdict,
    pub rule_version: String,
    pub action: ReviewAction,
    pub limitations: Vec<String>,
    pub indicators: Vec<String>,
    pub analyzed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct SignedRuleBundle {
    pub version: String,
    /// Canonical UTF-8 rules JSON payload covered by `signature_mqg1`.
    pub rules_json: String,
    pub signature_ed25519: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_mqg1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_key_mqv1: Option<String>,
    pub public_key_id: String,
    pub rules_count: u32,
    pub published_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewVerdict {
    Inconclusive,
    Suspicious,
    HighRisk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReviewAction {
    VerifyIndependently,
    DoNotProceed,
}
