use crate::access::Monitor;
use axum::{
    Extension, Json, Router,
    extract::DefaultBodyLimit,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use safe_domain::entities::{security::*, telemetry::*};
use safe_infra::adapters::telemetry::{Projection, StoreError};

type Report<T> = Result<([(&'static str, &'static str); 2], Json<Vec<T>>), StatusCode>;

async fn report<T: Projection>(service: Monitor, headers: HeaderMap) -> Report<T> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    let mut rows = service
        .store
        .list::<T>(access.organization, access.policy.retention_days)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let truncated = if rows.len() > 1000 { "true" } else { "false" };
    rows.truncate(1000);
    Ok((
        [
            ("cache-control", "no-store"),
            ("x-safe-truncated", truncated),
        ],
        Json(rows),
    ))
}

#[utoipa::path(get,path="/api/v1/desktop/devices",security(("monitoring_key"=[])),responses(
    (status=200,description="Most recent records, capped at 1000. See X-Safe-Truncated.",body=Vec<NetworkDevice>),
    (status=401,description="Invalid credential"),(status=403,description="Reader required"),(status=503,description="Monitoring unavailable")
))]
pub async fn list_devices(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Report<NetworkDevice> {
    report(service, headers).await
}

#[utoipa::path(get,path="/api/v1/desktop/zeek/alerts",security(("monitoring_key"=[])),responses(
    (status=200,description="Most recent records, capped at 1000. See X-Safe-Truncated.",body=Vec<ZeekAlert>),
    (status=401,description="Invalid credential"),(status=403,description="Reader required"),(status=503,description="Monitoring unavailable")
))]
pub async fn list_zeek_alerts(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Report<ZeekAlert> {
    report(service, headers).await
}

#[utoipa::path(get,path="/api/v1/desktop/pcap/sessions",security(("monitoring_key"=[])),responses(
    (status=200,description="Most recent records, capped at 1000. See X-Safe-Truncated.",body=Vec<PacketCaptureSession>),
    (status=401,description="Invalid credential"),(status=403,description="Reader required"),(status=503,description="Monitoring unavailable")
))]
pub async fn list_pcap_sessions(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Report<PacketCaptureSession> {
    report(service, headers).await
}

#[utoipa::path(get,path="/api/v1/desktop/incidents",security(("monitoring_key"=[])),responses(
    (status=200,description="Most recent records, capped at 1000. See X-Safe-Truncated.",body=Vec<SecurityIncident>),
    (status=401,description="Invalid credential"),(status=403,description="Reader required"),(status=503,description="Monitoring unavailable")
))]
pub async fn list_incidents(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Report<SecurityIncident> {
    report(service, headers).await
}

#[utoipa::path(post,path="/api/v1/desktop/events",security(("monitoring_key"=[])),request_body=TelemetryEvent,responses(
    (status=200,description="Stored or previously accepted",body=Receipt),
    (status=401,description="Invalid credential"),(status=403,description="Sensor required"),
    (status=409,description="Event identity conflict"),(status=422,description="Observation outside sensor scope or invalid"),
    (status=503,description="Monitoring unavailable")
))]
pub async fn ingest_event(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(event): Json<TelemetryEvent>,
) -> Result<Json<Receipt>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, false)?;
    service
        .store
        .ingest(access.organization, access.principal, access.policy, event)
        .await
        .map(Json)
        .map_err(store_status)
}

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    Router::new()
        .route("/desktop/devices", get(list_devices))
        .route("/desktop/zeek/alerts", get(list_zeek_alerts))
        .route("/desktop/pcap/sessions", get(list_pcap_sessions))
        .route("/desktop/incidents", get(list_incidents))
        .route("/desktop/events", post(ingest_event))
        .route("/desktop/incidents/:id/history", get(incident_history))
        .route("/desktop/incidents/:id/status", post(update_incident))
        .layer(DefaultBodyLimit::max(16384))
}

use axum::extract::Path;
use safe_app::defense::Principal;
use uuid::Uuid;

fn store_status(error: StoreError) -> StatusCode {
    match error {
        StoreError::NotFound => StatusCode::NOT_FOUND,
        StoreError::Conflict => StatusCode::CONFLICT,
        StoreError::Invalid => StatusCode::UNPROCESSABLE_ENTITY,
        StoreError::Database(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

#[utoipa::path(get,path="/api/v1/desktop/incidents/{id}/history",security(("monitoring_key"=[])),
    params(("id"=Uuid,Path,description="Incident ID")),responses(
    (status=200,description="Latest 100 status changes in reverse order",body=IncidentHistory),
    (status=401,description="Credential required"),(status=403,description="Reader required"),
    (status=404,description="Incident not found"),(status=503,description="Monitoring unavailable")
))]
pub async fn incident_history(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<([(&'static str, &'static str); 1], Json<IncidentHistory>), StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    let history = service
        .store
        .history(
            access.organization,
            id,
            access.policy.retention_days,
            matches!(access.principal, Principal::Analyst(_)),
        )
        .await
        .map_err(store_status)?;
    Ok(([("cache-control", "no-store")], Json(history)))
}

#[utoipa::path(post,path="/api/v1/desktop/incidents/{id}/status",security(("monitoring_key"=[])),
    params(("id"=Uuid,Path,description="Incident ID")),request_body=IncidentUpdate,responses(
    (status=200,description="Updated incident",body=SecurityIncident),
    (status=401,description="Credential required"),(status=403,description="Analyst required"),
    (status=404,description="Incident not found"),(status=409,description="Incident changed, refresh before retrying"),
    (status=422,description="Invalid status transition or note"),(status=503,description="Monitoring unavailable")
))]
pub async fn update_incident(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(update): Json<IncidentUpdate>,
) -> Result<Json<SecurityIncident>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    let Principal::Analyst(actor) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    service
        .store
        .change_status(
            access.organization,
            id,
            access.policy.retention_days,
            actor,
            update,
        )
        .await
        .map(Json)
        .map_err(store_status)
}
