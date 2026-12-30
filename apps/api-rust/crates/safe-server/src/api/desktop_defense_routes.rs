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

#[utoipa::path(get,path="/api/v1/desktop/agents",security(("monitoring_key"=[])),responses(
    (status=200,description="Last contact per agent, capped at 1000. See X-Safe-Truncated.",body=Vec<AgentContact>),
    (status=401,description="Invalid credential"),(status=403,description="Reader required"),(status=503,description="Monitoring unavailable")
))]
pub async fn list_agents(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Report<AgentContact> {
    report(service, headers).await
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
    let standard = Router::new()
        .route(
            "/desktop/incidents/:id/response",
            get(response_panel).post(request_response),
        )
        .route("/endpoint/sync", post(sync_endpoint))
        .route("/desktop/agents", get(list_agents))
        .route("/desktop/devices", get(list_devices))
        .route("/desktop/zeek/alerts", get(list_zeek_alerts))
        .route("/desktop/pcap/sessions", get(list_pcap_sessions))
        .route("/desktop/incidents", get(list_incidents))
        .route("/desktop/events", post(ingest_event))
        .route("/desktop/incidents/:id/history", get(incident_history))
        .route("/desktop/incidents/:id/status", post(update_incident))
        .route("/desktop/rules", get(list_soc_rules))
        .route("/desktop/posture", get(get_soc_posture))
        .layer(DefaultBodyLimit::max(16384));

    let pcap_upload = Router::new()
        .route("/desktop/pcap/analyze", post(analyze_pcap_upload))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024));

    standard.merge(pcap_upload)
}

use axum::extract::Path;
use safe_app::correlation::{
    CorrelationRule, PcapUploadSummary, default_soc_rules, inspect_pcap_for_soc,
};
use safe_app::defense::Principal;
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Serialize, ToSchema)]
pub struct SocPostureSummary {
    pub engines: Vec<String>,
    pub active_rule_count: usize,
    pub simulation_mode: bool,
    pub devices_count: usize,
    pub alerts_count: usize,
    pub open_incidents_count: usize,
    pub contained_incidents_count: usize,
    pub pcap_sessions_count: usize,
}

#[utoipa::path(get,path="/api/v1/desktop/rules",security(("monitoring_key"=[])),responses(
    (status=200,description="Active SOC correlation rules",body=Vec<CorrelationRule>)
))]
pub async fn list_soc_rules(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Result<Json<Vec<CorrelationRule>>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let _access = service.authorize(&headers, true)?;
    Ok(Json(default_soc_rules()))
}

#[utoipa::path(get,path="/api/v1/desktop/posture",security(("monitoring_key"=[])),responses(
    (status=200,description="SOC engine and real-time backend metrics summary",body=SocPostureSummary)
))]
pub async fn get_soc_posture(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Result<Json<SocPostureSummary>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    let retention = access.policy.retention_days;
    let (devices, alerts, incidents, sessions) = tokio::try_join!(
        service
            .store
            .list::<NetworkDevice>(access.organization, retention),
        service
            .store
            .list::<ZeekAlert>(access.organization, retention),
        service
            .store
            .list::<SecurityIncident>(access.organization, retention),
        service
            .store
            .list::<PacketCaptureSession>(access.organization, retention),
    )
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let open_incidents_count = incidents
        .iter()
        .filter(|i| {
            matches!(
                i.status,
                IncidentStatus::Open | IncidentStatus::Investigating
            )
        })
        .count();
    let contained_incidents_count = incidents
        .iter()
        .filter(|i| {
            matches!(
                i.status,
                IncidentStatus::Contained | IncidentStatus::Resolved
            )
        })
        .count();
    let rules = default_soc_rules();
    Ok(Json(SocPostureSummary {
        engines: vec![
            "pcap".into(),
            "zeek".into(),
            "suricata".into(),
            "endpoint".into(),
        ],
        active_rule_count: rules.iter().filter(|r| r.enabled).count(),
        simulation_mode: true,
        devices_count: devices.len(),
        alerts_count: alerts.len(),
        open_incidents_count,
        contained_incidents_count,
        pcap_sessions_count: sessions.len(),
    }))
}

#[utoipa::path(post,path="/api/v1/desktop/pcap/analyze",security(("monitoring_key"=[])),responses(
    (status=200,description="Parsed PCAP session, alerts, and correlated incidents",body=PcapUploadSummary),
    (status=422,description="Invalid PCAP payload")
))]
pub async fn analyze_pcap_upload(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Result<Json<PcapUploadSummary>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let _access = service.authorize(&headers, true)?;
    let rules = default_soc_rules();
    let summary = inspect_pcap_for_soc(&body, "upload", &rules)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(summary))
}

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
            matches!(
                access.principal,
                Principal::Analyst(_) | Principal::Responder(_)
            ),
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
    let (Principal::Analyst(actor) | Principal::Responder(actor)) = access.principal else {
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

use ed25519_dalek::Signer;
use safe_domain::entities::response::*;
type Private<T> = Result<([(&'static str, &'static str); 1], Json<T>), StatusCode>;
fn private<T>(value: T) -> Private<T> {
    Ok(([("cache-control", "no-store")], Json(value)))
}

#[utoipa::path(get,path="/api/v1/desktop/incidents/{id}/response",security(("monitoring_key"=[])),
    params(("id"=Uuid,Path,description="Incident ID")),responses(
    (status=200,description="Latest 20 device actions and permitted next steps",body=ResponsePanel),
    (status=403,description="Reader required"),(status=404,description="Unknown incident")
))]
pub async fn response_panel(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Private<ResponsePanel> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    private(
        service
            .store
            .response_panel(
                access.organization,
                id,
                access.policy,
                service.enabled_devices(access.organization),
                matches!(access.principal, Principal::Responder(_)),
            )
            .await
            .map_err(store_status)?,
    )
}

#[utoipa::path(post,path="/api/v1/desktop/incidents/{id}/response",security(("monitoring_key"=[])),
    params(("id"=Uuid,Path,description="Incident ID")),request_body=ActionRequest,responses(
    (status=200,description="Queued time-limited action",body=Command),
    (status=403,description="Responder required"),(status=404,description="Unknown incident"),
    (status=409,description="Stale request"),(status=422,description="Action not permitted")
))]
pub async fn request_response(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(request): Json<ActionRequest>,
) -> Private<Command> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, true)?;
    let Principal::Responder(actor) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    private(
        service
            .store
            .request_action(
                access.organization,
                id,
                access.policy,
                service.enabled_devices(access.organization),
                actor,
                request,
            )
            .await
            .map_err(store_status)?,
    )
}

#[utoipa::path(post,path="/api/v1/endpoint/sync",security(("monitoring_key"=[])),request_body=SyncRequest,responses(
    (status=200,description="Signed desired state bound to this device and request",body=SignedPolicy),
    (status=403,description="Endpoint credential required"),(status=422,description="Invalid nonce"),
    (status=503,description="Policy signing not configured")
))]
pub async fn sync_endpoint(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(request): Json<SyncRequest>,
) -> Private<SignedPolicy> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize(&headers, false)?;
    let Principal::Endpoint(device) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    let signer = service
        .signer
        .as_ref()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    if request.nonce.is_nil() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let enabled = service
        .enabled_devices(access.organization)
        .contains(&device);
    let policy = service
        .store
        .sync_actions(
            access.organization,
            device,
            access.policy,
            &request,
            enabled,
        )
        .await
        .map_err(store_status)?;
    let signature = hex::encode(signer.sign(&policy.signing_bytes()).to_bytes());
    private(SignedPolicy { policy, signature })
}
