use axum::{Json, Router, routing::get};
use safe_domain::entities::security::{
    NetworkDevice, PacketCaptureSession, SecurityIncident, ZeekAlert,
};

use crate::state::AppState;

#[utoipa::path(
    get,
    path = "/api/v1/desktop/devices",
    responses(
        (status = 200, description = "Monitored network devices", body = Vec<NetworkDevice>)
    )
)]
pub async fn list_devices() -> Json<Vec<NetworkDevice>> {
    Json(Vec::new())
}

#[utoipa::path(
    get,
    path = "/api/v1/desktop/zeek/alerts",
    responses(
        (status = 200, description = "Zeek protocol & attack detection alerts", body = Vec<ZeekAlert>)
    )
)]
pub async fn list_zeek_alerts() -> Json<Vec<ZeekAlert>> {
    Json(Vec::new())
}

#[utoipa::path(
    get,
    path = "/api/v1/desktop/pcap/sessions",
    responses(
        (status = 200, description = "Full packet capture sessions", body = Vec<PacketCaptureSession>)
    )
)]
pub async fn list_pcap_sessions() -> Json<Vec<PacketCaptureSession>> {
    Json(Vec::new())
}

#[utoipa::path(
    get,
    path = "/api/v1/desktop/incidents",
    responses(
        (status = 200, description = "Threat hunting incidents", body = Vec<SecurityIncident>)
    )
)]
pub async fn list_incidents() -> Json<Vec<SecurityIncident>> {
    Json(Vec::new())
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/desktop/devices", get(list_devices))
        .route("/desktop/zeek/alerts", get(list_zeek_alerts))
        .route("/desktop/pcap/sessions", get(list_pcap_sessions))
        .route("/desktop/incidents", get(list_incidents))
}
