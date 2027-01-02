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
    let access = service.authorize_async(&headers, true).await?;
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
    let access = service.authorize_async(&headers, false).await?;
    let receipt = service
        .store
        .ingest(access.organization, access.principal, access.policy, event)
        .await
        .map_err(store_status)?;
    service.notify_telemetry_change(access.organization);
    Ok(Json(receipt))
}

pub fn router<S: Clone + Send + Sync + 'static>() -> Router<S> {
    let standard = Router::new()
        .route(
            "/desktop/incidents/:id/response",
            get(response_panel).post(request_response),
        )
        .route("/desktop/agent/bundle-info", get(agent_bundle_info))
        .route("/desktop/agent/enroll", post(enroll_agent))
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
        .route("/desktop/attack-map", get(get_attack_map))
        .route("/desktop/soc/correlate", post(correlate_soc_events))
        .route("/desktop/stream", get(stream_soc_telemetry))
        .route("/desktop/policies/backtest", post(backtest_policy_route))
        .route("/desktop/compliance/audit", post(audit_compliance_route))
        .layer(DefaultBodyLimit::max(16384));

    let pcap_upload = Router::new()
        .route("/desktop/pcap/analyze", post(analyze_pcap_upload))
        .layer(DefaultBodyLimit::max(10 * 1024 * 1024));

    standard.merge(pcap_upload)
}

use axum::extract::Path;
use axum::response::sse::{Event, KeepAlive, Sse};
use safe_app::correlation::{
    AutonomousDecision, CorrelationRule, PcapUploadSummary, correlate_alerts, default_soc_rules,
    evaluate_autonomous_playbook, inspect_pcap_for_soc,
};
use safe_app::defense::Principal;
use safe_app::policy_engine::{BacktestSummary, HistoricalEvent, PolicyDocument, backtest_policy};
use safe_app::publisher_audit::{
    ComplianceAuditReport, InstalledSoftware, audit_software_inventory,
};
use serde::{Deserialize, Serialize};
use std::convert::Infallible;
use std::time::Duration;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GeoPoint {
    pub lat: f64,
    pub lon: f64,
    pub label: String,
    pub country_code: String,
    pub is_private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AttackMapFlow {
    pub id: Uuid,
    pub source_ip: String,
    pub destination_ip: String,
    pub destination_port: u16,
    pub protocol: String,
    pub signature: String,
    pub severity: ThreatSeverity,
    pub detected_at: chrono::DateTime<chrono::Utc>,
    pub source_geo: GeoPoint,
    pub destination_geo: GeoPoint,
}

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AttackMapResponse {
    pub simulation_mode: bool,
    pub geoip_loaded: bool,
    pub hq: GeoPoint,
    pub flows: Vec<AttackMapFlow>,
    pub counts_by_severity: std::collections::BTreeMap<String, usize>,
}

struct GeoIpCidrEntry {
    network: u32,
    mask: u32,
    prefix_len: u8,
    country_code: String,
    label: String,
    lat: f64,
    lon: f64,
}

fn parse_ipv4_cidr(raw: &str) -> Option<(u32, u32, u8)> {
    let (ip_str, prefix_str) = raw.trim().split_once('/')?;
    let ip: std::net::Ipv4Addr = ip_str.trim().parse().ok()?;
    let prefix_len: u8 = prefix_str.trim().parse().ok()?;
    if prefix_len > 32 {
        return None;
    }
    let mask = if prefix_len == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix_len)
    };
    let network = u32::from(ip) & mask;
    Some((network, mask, prefix_len))
}

fn load_geoip_csv_entries() -> &'static Vec<GeoIpCidrEntry> {
    static ENTRIES: std::sync::OnceLock<Vec<GeoIpCidrEntry>> = std::sync::OnceLock::new();
    ENTRIES.get_or_init(|| {
        let Ok(path) = std::env::var("SAFE_GEOIP_CSV") else {
            return Vec::new();
        };
        let Ok(content) = std::fs::read_to_string(path.trim()) else {
            return Vec::new();
        };
        let mut entries = Vec::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split(',').collect();
            if parts.len() < 5 {
                continue;
            }
            let Some((network, mask, prefix_len)) = parse_ipv4_cidr(parts[0]) else {
                continue;
            };
            let Ok(lat) = parts[3].trim().parse::<f64>() else {
                continue;
            };
            let Ok(lon) = parts[4].trim().parse::<f64>() else {
                continue;
            };
            entries.push(GeoIpCidrEntry {
                network,
                mask,
                prefix_len,
                country_code: parts[1].trim().to_ascii_uppercase(),
                label: parts[2].trim().to_string(),
                lat,
                lon,
            });
        }
        entries.sort_by(|a, b| b.prefix_len.cmp(&a.prefix_len));
        entries
    })
}

pub fn org_hq_geo() -> GeoPoint {
    let lat = std::env::var("SAFE_ORG_HQ_LAT")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| (-90.0..=90.0).contains(v))
        .unwrap_or(24.7136);
    let lon = std::env::var("SAFE_ORG_HQ_LON")
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| (-180.0..=180.0).contains(v))
        .unwrap_or(46.6753);
    let label = std::env::var("SAFE_ORG_HQ_LABEL")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "HQ / LAN".to_string());
    let country_code = std::env::var("SAFE_ORG_HQ_COUNTRY")
        .ok()
        .map(|v| v.trim().to_ascii_uppercase())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "SA".to_string());
    GeoPoint {
        lat,
        lon,
        label,
        country_code,
        is_private: true,
    }
}

fn is_non_public_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xffc0) == 0xfe80
        }
    }
}

pub fn classify_ip_geo(ip: &str, hq: &GeoPoint) -> GeoPoint {
    let Ok(addr) = ip.trim().parse::<std::net::IpAddr>() else {
        return hq.clone();
    };
    if is_non_public_ip(addr) {
        return hq.clone();
    }
    if let std::net::IpAddr::V4(v4) = addr {
        let val = u32::from(v4);
        for entry in load_geoip_csv_entries() {
            if (val & entry.mask) == entry.network {
                return GeoPoint {
                    lat: entry.lat,
                    lon: entry.lon,
                    label: entry.label.clone(),
                    country_code: entry.country_code.clone(),
                    is_private: false,
                };
            }
        }
        let first = v4.octets()[0];
        let (lat, lon, label) = match first {
            // Standard IANA /8 RIR approximations (used only when no offline GeoIP CSV is loaded)
            1
            | 14
            | 27
            | 36
            | 39
            | 42
            | 49
            | 58..=61
            | 101
            | 103
            | 106
            | 110..=126
            | 133
            | 150
            | 153
            | 163
            | 175
            | 180
            | 182
            | 183
            | 202
            | 203
            | 210
            | 211
            | 218..=223 => (22.3, 114.2, "APNIC Region"),
            2
            | 5
            | 25
            | 31
            | 37
            | 46
            | 51
            | 53
            | 57
            | 62
            | 77..=95
            | 109
            | 141
            | 145
            | 151
            | 176
            | 178
            | 185
            | 188
            | 193..=195
            | 212
            | 213
            | 217 => (48.8, 18.0, "RIPE NCC Region"),
            41 | 102 | 105 | 154 | 196 | 197 => (6.5, 19.0, "AFRINIC Region"),
            177 | 179 | 181 | 186 | 187 | 189..=191 | 200 | 201 => (-14.2, -51.9, "LACNIC Region"),
            _ => (39.8, -98.5, "ARIN Region"),
        };
        GeoPoint {
            lat,
            lon,
            label: label.to_string(),
            country_code: "RIR".to_string(),
            is_private: false,
        }
    } else {
        GeoPoint {
            lat: 30.0,
            lon: 15.0,
            label: "Global IPv6".to_string(),
            country_code: "IP6".to_string(),
            is_private: false,
        }
    }
}

pub fn build_attack_flows(alerts: &[ZeekAlert], hq: &GeoPoint, limit: usize) -> Vec<AttackMapFlow> {
    let mut sorted: Vec<&ZeekAlert> = alerts.iter().collect();
    sorted.sort_by(|a, b| b.detected_at.cmp(&a.detected_at));
    sorted
        .into_iter()
        .take(limit)
        .map(|alert| AttackMapFlow {
            id: alert.id,
            source_ip: alert.source_ip.clone(),
            destination_ip: alert.destination_ip.clone(),
            destination_port: alert.destination_port,
            protocol: alert.protocol.clone(),
            signature: alert.signature.clone(),
            severity: alert.severity.clone(),
            detected_at: alert.detected_at,
            source_geo: classify_ip_geo(&alert.source_ip, hq),
            destination_geo: classify_ip_geo(&alert.destination_ip, hq),
        })
        .collect()
}

#[utoipa::path(get,path="/api/v1/desktop/attack-map",security(("monitoring_key"=[])),responses(
    (status=200,description="Geographic attack flow visualization payload derived from tenant Zeek/endpoint alerts",body=AttackMapResponse)
))]
pub async fn get_attack_map(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Result<Json<AttackMapResponse>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize_async(&headers, true).await?;
    let retention = access.policy.retention_days;
    let (devices, alerts, sessions) = tokio::try_join!(
        service
            .store
            .list::<NetworkDevice>(access.organization, retention),
        service
            .store
            .list::<ZeekAlert>(access.organization, retention),
        service
            .store
            .list::<PacketCaptureSession>(access.organization, retention),
    )
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let hq = org_hq_geo();
    let flows = build_attack_flows(&alerts, &hq, 80);
    let mut counts_by_severity = std::collections::BTreeMap::new();
    for key in ["critical", "high", "medium", "low"] {
        counts_by_severity.insert(key.to_string(), 0usize);
    }
    for alert in &alerts {
        let key = match alert.severity {
            ThreatSeverity::Critical => "critical",
            ThreatSeverity::High => "high",
            ThreatSeverity::Medium => "medium",
            ThreatSeverity::Low => "low",
        };
        *counts_by_severity.entry(key.to_string()).or_insert(0) += 1;
    }

    Ok(Json(AttackMapResponse {
        simulation_mode: devices.is_empty() && alerts.is_empty() && sessions.is_empty(),
        geoip_loaded: !load_geoip_csv_entries().is_empty(),
        hq,
        flows,
        counts_by_severity,
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct CorrelateRequest {
    #[serde(default)]
    pub safe_ips: Vec<String>,
}

#[derive(Serialize, ToSchema)]
pub struct AutonomousPlaybookReport {
    pub incidents: Vec<SecurityIncident>,
    pub decisions: Vec<AutonomousDecision>,
}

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
    let _access = service.authorize_async(&headers, true).await?;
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
    let access = service.authorize_async(&headers, true).await?;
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
    let simulation_mode = devices.is_empty() && alerts.is_empty() && sessions.is_empty();
    Ok(Json(SocPostureSummary {
        engines: vec![
            "pcap".into(),
            "zeek".into(),
            "suricata".into(),
            "endpoint".into(),
        ],
        active_rule_count: rules.iter().filter(|r| r.enabled).count(),
        simulation_mode,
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
    let _access = service.authorize_async(&headers, true).await?;
    let rules = default_soc_rules();
    let summary = inspect_pcap_for_soc(&body, "upload", &rules)
        .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    Ok(Json(summary))
}

#[utoipa::path(post,path="/api/v1/desktop/soc/correlate",security(("monitoring_key"=[])),request_body=CorrelateRequest,responses(
    (status=200,description="Autonomous SOC correlation and playbook decisions",body=AutonomousPlaybookReport)
))]
pub async fn correlate_soc_events(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(req): Json<CorrelateRequest>,
) -> Result<Json<AutonomousPlaybookReport>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize_async(&headers, true).await?;
    let alerts = service
        .store
        .list::<ZeekAlert>(access.organization, access.policy.retention_days)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let safe_ips: Vec<std::net::IpAddr> =
        req.safe_ips.iter().filter_map(|s| s.parse().ok()).collect();
    let rules = default_soc_rules();
    let incidents = correlate_alerts(&alerts, &rules);
    let decisions = evaluate_autonomous_playbook(&alerts, &rules, &safe_ips);
    Ok(Json(AutonomousPlaybookReport {
        incidents,
        decisions,
    }))
}

#[derive(Deserialize)]
pub struct BacktestRequest {
    pub policy: PolicyDocument,
    pub events: Vec<HistoricalEvent>,
}

#[derive(Deserialize)]
pub struct ComplianceAuditRequest {
    pub software: Vec<InstalledSoftware>,
    #[serde(default)]
    pub trusted_certs: std::collections::HashMap<String, String>,
}

pub async fn backtest_policy_route(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(req): Json<BacktestRequest>,
) -> Result<Json<BacktestSummary>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let _access = service.authorize_async(&headers, true).await?;
    Ok(Json(backtest_policy(&req.policy, &req.events)))
}

pub async fn audit_compliance_route(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(req): Json<ComplianceAuditRequest>,
) -> Result<Json<ComplianceAuditReport>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let _access = service.authorize_async(&headers, true).await?;
    Ok(Json(audit_software_inventory(
        &req.software,
        &req.trusted_certs,
    )))
}

async fn build_soc_telemetry_event(
    service: &crate::access::Monitoring,
    org: Uuid,
    retention: u16,
) -> Option<Event> {
    let (alerts, incidents) = tokio::try_join!(
        service.store.list::<ZeekAlert>(org, retention),
        service.store.list::<SecurityIncident>(org, retention),
    )
    .ok()?;
    let decisions = evaluate_autonomous_playbook(&alerts, &default_soc_rules(), &[]);
    let hq = org_hq_geo();
    let recent_flows = build_attack_flows(&alerts, &hq, 40);
    let payload = serde_json::json!({
        "alerts_count": alerts.len(),
        "incidents_count": incidents.len(),
        "decisions": decisions,
        "recent_flows": recent_flows,
        "ts": chrono::Utc::now().to_rfc3339(),
    });
    serde_json::to_string(&payload)
        .ok()
        .map(|json| Event::default().event("telemetry").data(json))
}

pub async fn stream_soc_telemetry(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Result<Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize_async(&headers, true).await?;
    let org = access.organization;
    let retention = access.policy.retention_days;
    // Subscribe before building the initial snapshot so updates during snapshot read are not lost.
    let mut rx = service.subscribe_telemetry();

    let stream = async_stream::stream! {
        if let Some(initial) = build_soc_telemetry_event(&service, org, retention).await {
            yield Ok(initial);
        }
        loop {
            match rx.recv().await {
                Ok(changed_org) => {
                    if changed_org != org {
                        continue;
                    }
                    // Coalesce burst updates for the same organization into one DB snapshot read.
                    while let Ok(_other_org) = rx.try_recv() {}
                    if let Some(event) = build_soc_telemetry_event(&service, org, retention).await {
                        yield Ok(event);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    if let Some(event) = build_soc_telemetry_event(&service, org, retention).await {
                        yield Ok(event);
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            }
        }
    };

    Ok(Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15))))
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
    let access = service.authorize_async(&headers, true).await?;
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
    let access = service.authorize_async(&headers, true).await?;
    let (Principal::Analyst(actor) | Principal::Responder(actor)) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    let updated = service
        .store
        .change_status(
            access.organization,
            id,
            access.policy.retention_days,
            actor,
            update,
        )
        .await
        .map_err(store_status)?;
    service.notify_telemetry_change(access.organization);
    Ok(Json(updated))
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
    let access = service.authorize_async(&headers, true).await?;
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
    let access = service.authorize_async(&headers, true).await?;
    let Principal::Responder(actor) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    let command = service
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
        .map_err(store_status)?;
    service.notify_telemetry_change(access.organization);
    private(command)
}

#[derive(serde::Serialize)]
pub struct AgentBundleInfo {
    pub organization_id: uuid::Uuid,
    pub minimum_policy_version: u32,
    pub policy_public_key: String,
    pub policy_public_key_mqv1: Option<String>,
    pub release_manifest_url: &'static str,
}

#[derive(Deserialize, ToSchema)]
pub struct EnrollAgentRequest {
    pub device_id: Uuid,
    pub endpoint_key: String,
    #[serde(default)]
    pub enforce: bool,
}

#[derive(Serialize, ToSchema)]
pub struct EnrollAgentResponse {
    pub enrolled: bool,
    pub organization_id: Uuid,
    pub device_id: Uuid,
}

pub async fn enroll_agent(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
    Json(payload): Json<EnrollAgentRequest>,
) -> Result<Json<EnrollAgentResponse>, StatusCode> {
    use sha2::{Digest, Sha256};
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize_async(&headers, true).await?;
    if payload.device_id.is_nil()
        || !(32..=256).contains(&payload.endpoint_key.len())
        || !payload.endpoint_key.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let key_hash = hex::encode(Sha256::digest(payload.endpoint_key.as_bytes()));
    service
        .store
        .enroll_endpoint(
            access.organization,
            payload.device_id,
            &key_hash,
            payload.enforce,
        )
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    service.notify_telemetry_change(access.organization);
    Ok(Json(EnrollAgentResponse {
        enrolled: true,
        organization_id: access.organization,
        device_id: payload.device_id,
    }))
}

pub async fn agent_bundle_info(
    Extension(service): Extension<Monitor>,
    headers: HeaderMap,
) -> Result<Json<AgentBundleInfo>, StatusCode> {
    let service = service.ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let access = service.authorize_async(&headers, true).await?;
    let policy_public_key = service
        .signer
        .as_ref()
        .map(|s| hex::encode(s.verifying_key().to_bytes()))
        .unwrap_or_default();
    let policy_public_key_mqv1 = service
        .hybrid_signer
        .as_ref()
        .map(|h| hex::encode(h.verification_blob()));
    Ok(Json(AgentBundleInfo {
        organization_id: access.organization,
        minimum_policy_version: access.policy.version.max(1),
        policy_public_key,
        policy_public_key_mqv1,
        release_manifest_url: "https://updates.mulverse.com/safe/releases/latest-agent.json",
    }))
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
    let access = service.authorize_async(&headers, false).await?;
    let Principal::Endpoint(device) = access.principal else {
        return Err(StatusCode::FORBIDDEN);
    };
    if service.hybrid_signer.is_none() && service.signer.is_none() {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    if request.nonce.is_nil() {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let enabled = service
        .enabled_devices(access.organization)
        .contains(&device);
    let had_ack = request.acknowledgement.is_some();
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
    if had_ack {
        service.notify_telemetry_change(access.organization);
    }
    let signature = if let Some(ref hybrid) = service.hybrid_signer {
        let issued_unix = policy.issued_at.timestamp().max(0) as u64;
        let mqg1 = safe_crypto::signing_domains::sign_agent_policy(
            hybrid,
            &policy.signing_bytes(),
            policy.version,
            *policy.nonce.as_bytes(),
            issued_unix,
            60,
        )
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        hex::encode(mqg1)
    } else if let Some(ref legacy_signer) = service.signer {
        hex::encode(legacy_signer.sign(&policy.signing_bytes()).to_bytes())
    } else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    private(SignedPolicy { policy, signature })
}
