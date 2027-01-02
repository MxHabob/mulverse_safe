pub mod api;
pub mod rate_limit;
pub mod state;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderName, HeaderValue, Method, header},
};
use safe_entitlements::{ModuleDescriptor, ModuleId, ModuleRegistry};
use state::AppState;
use tower_http::{
    cors::CorsLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
};
use utoipa::OpenApi;

pub fn compiled_module_registry() -> ModuleRegistry {
    let mut registry = ModuleRegistry::new();
    #[cfg(feature = "network_zeek")]
    registry.register(ModuleDescriptor {
        id: ModuleId::NetworkZeek,
        display_name: "Network & Zeek Protocol Defense",
        route_prefix: "/api/v1/desktop",
        mandatory: false,
    });
    #[cfg(feature = "packet_capture")]
    registry.register(ModuleDescriptor {
        id: ModuleId::PacketCapture,
        display_name: "Full Packet Capture",
        route_prefix: "/api/v1/desktop/pcap",
        mandatory: false,
    });
    #[cfg(feature = "threat_hunting")]
    registry.register(ModuleDescriptor {
        id: ModuleId::ThreatHunting,
        display_name: "Threat Hunting & Incident Management",
        route_prefix: "/api/v1/desktop/incidents",
        mandatory: false,
    });
    #[cfg(feature = "mobile_shield")]
    registry.register(ModuleDescriptor {
        id: ModuleId::MobileShield,
        display_name: "Mobile Shield",
        route_prefix: "/api/v1/mobile",
        mandatory: false,
    });
    #[cfg(feature = "ai_risk")]
    registry.register(ModuleDescriptor {
        id: ModuleId::AiRisk,
        display_name: "AI Risk Analysis",
        route_prefix: "/api/v1/mobile/scam",
        mandatory: false,
    });
    registry
}

#[derive(OpenApi)]
#[openapi(
    info(
        title = "Mulverse Safe API",
        version = "0.1.0",
        description = "Mulverse Safe SaaS Cybersecurity Platform API"
    ),
    modifiers(&MonitoringSecurity),
    paths(
        api::desktop_defense_routes::sync_endpoint,
        api::desktop_defense_routes::response_panel,
        api::desktop_defense_routes::request_response,
        api::desktop_defense_routes::ingest_event,
        api::desktop_defense_routes::incident_history,
        api::desktop_defense_routes::update_incident,
        api::health_routes::health_check,
        api::auth_routes::register,
        api::auth_routes::login,
        api::auth_routes::refresh,
        api::auth_routes::logout,
        api::auth_routes::me,
        api::auth_routes::request_email_code,
        api::auth_routes::verify_email_code,
        api::auth_routes::list_organizations,
        api::auth_routes::create_organization,
        api::auth_routes::switch_organization,
        api::vault_routes::sync_vault,
        api::vault_routes::get_vault_state,
        api::legacy_routes::get_legacy_plan,
        api::legacy_routes::setup_legacy_plan,
        api::legacy_routes::legacy_heartbeat,
        api::legacy_routes::revoke_legacy_plan,
        api::legacy_routes::list_legacy_grants,
        api::legacy_routes::request_legacy_unlock,
        api::legacy_routes::reject_legacy_unlock,
        api::legacy_routes::claim_legacy_share,
        api::entitlement_routes::get_entitlements,
        api::license_routes::get_license_state,
        api::license_routes::activate_license,
        api::desktop_defense_routes::list_devices,
        api::desktop_defense_routes::list_agents,
        api::desktop_defense_routes::list_zeek_alerts,
        api::desktop_defense_routes::list_pcap_sessions,
        api::desktop_defense_routes::list_incidents,
        api::mobile_shield_routes::analyze_scam,
        api::mobile_shield_routes::check_link,
        api::mobile_shield_routes::get_latest_rules,
        api::mobile_shield_routes::submit_feedback,
    ),
    components(schemas(
        api::health_routes::HealthResponse,
        api::auth_routes::RegisterRequest,
        api::auth_routes::LoginRequest,
        api::auth_routes::RefreshRequest,
        api::auth_routes::AuthSessionResponse,
        api::auth_routes::AuthMeResponse,
        api::auth_routes::EmailCodeRequest,
        api::auth_routes::EmailCodeResponse,
        api::auth_routes::EmailVerifyRequest,
        api::auth_routes::OrganizationSummaryDto,
        api::auth_routes::CreateOrganizationRequest,
        api::auth_routes::SwitchOrganizationRequest,
        api::vault_routes::VaultItemDto,
        api::vault_routes::VaultStateHeadDto,
        api::vault_routes::SignedVaultHeadDto,
        api::vault_routes::VaultSyncRequest,
        api::vault_routes::VaultSyncResponse,
        api::legacy_routes::LegacyHeirSetupItem,
        api::legacy_routes::SetupLegacyRequest,
        api::legacy_routes::LegacyHeirResponse,
        api::legacy_routes::LegacyUnlockRequestResponse,
        api::legacy_routes::LegacyPlanResponse,
        api::legacy_routes::LegacyOwnerPlanEnvelope,
        api::legacy_routes::LegacyGrantsEnvelope,
        api::legacy_routes::HeirGrantSummaryResponse,
        api::legacy_routes::PlanActionRequest,
        api::legacy_routes::RejectUnlockRequest,
        api::legacy_routes::LegacyClaimResponse,
        api::legacy_routes::LegacyOkResponse,
        api::entitlement_routes::CompiledModuleDto,
        api::entitlement_routes::OrganizationEntitlementsDto,
        api::license_routes::ActivateLicenseRequest,
        api::license_routes::LicenseStateResponse,
        api::mobile_shield_routes::ScamAnalyzeRequest,
        api::mobile_shield_routes::LinkCheckRequest,
        safe_domain::entities::security::ReviewAction,
        safe_domain::entities::security::ReviewVerdict,
        api::mobile_shield_routes::FeedbackRequest,
        safe_domain::entities::response::AgentMode,
        safe_domain::entities::response::AgentContact,
        safe_domain::entities::response::Collector,
        safe_domain::entities::response::DetectionHealth,
        safe_domain::entities::response::Action,
        safe_domain::entities::response::Outcome,
        safe_domain::entities::response::Acknowledgement,
        safe_domain::entities::response::ActionRequest,
        safe_domain::entities::response::Command,
        safe_domain::entities::response::ActionRecord,
        safe_domain::entities::response::ResponsePanel,
        safe_domain::entities::response::SyncRequest,
        safe_domain::entities::response::DevicePolicy,
        safe_domain::entities::response::SignedPolicy,
        safe_domain::entities::telemetry::IncidentChange,
        safe_domain::entities::telemetry::IncidentHistory,
        safe_domain::entities::telemetry::IncidentUpdate,
        safe_domain::entities::telemetry::Sensor,
        safe_domain::entities::telemetry::EvidenceKind,
        safe_domain::entities::telemetry::Finding,
        safe_domain::entities::telemetry::SysmonReference,
        safe_domain::entities::telemetry::Observation,
        safe_domain::entities::telemetry::TelemetryEvent,
        safe_domain::entities::telemetry::Recommendation,
        safe_domain::entities::telemetry::IncidentAssessment,
        safe_domain::entities::telemetry::Receipt,
        safe_domain::entities::security::ThreatSeverity,
        safe_domain::entities::security::IncidentStatus,
        safe_domain::entities::security::NetworkDevice,
        safe_domain::entities::security::ZeekAlert,
        safe_domain::entities::security::PacketCaptureSession,
        safe_domain::entities::security::SecurityIncident,
        safe_domain::entities::security::ScamAnalysisResult,
        safe_domain::entities::security::SignedRuleBundle,
    ))
)]
pub struct ApiDoc;

const DEV_CORS_ORIGINS: &[&str] = &[
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
];

/// Resolves the CORS allowlist from `SAFE_CORS_ORIGINS` (comma-separated exact
/// origins). Wildcards are always rejected. When unset, development builds allow
/// the local web/Tauri origins and release builds allow no cross-origin requests.
pub fn resolve_cors_origins_from(raw: Option<&str>, is_release: bool) -> Vec<HeaderValue> {
    if let Some(raw) = raw {
        let origins: Vec<HeaderValue> = raw
            .split(',')
            .map(|origin| origin.trim().trim_end_matches('/'))
            .filter(|origin| !origin.is_empty() && !origin.contains('*'))
            .filter_map(|origin| HeaderValue::from_str(origin).ok())
            .collect();
        if !origins.is_empty() {
            return origins;
        }
    }
    if is_release {
        return Vec::new();
    }
    DEV_CORS_ORIGINS
        .iter()
        .map(|origin| HeaderValue::from_static(origin))
        .collect()
}

fn cors_origins_from_env() -> Vec<HeaderValue> {
    let raw = std::env::var("SAFE_CORS_ORIGINS").ok();
    resolve_cors_origins_from(raw.as_deref(), !cfg!(debug_assertions))
}

fn cors_layer(origins: Vec<HeaderValue>) -> CorsLayer {
    CorsLayer::new()
        .expose_headers([HeaderName::from_static("x-safe-truncated")])
        .allow_origin(origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            header::ACCEPT,
            header::ORIGIN,
            header::CACHE_CONTROL,
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("x-safe-org-id"),
            HeaderName::from_static("x-api-key"),
        ])
}

pub fn build_router(state: AppState) -> Router {
    build_router_with_origins(state, cors_origins_from_env())
}

pub fn build_router_with_origins(state: AppState, origins: Vec<HeaderValue>) -> Router {
    Router::new()
        .merge(api::health_routes::router())
        .nest("/api/v1", api::router())
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(axum::Extension(state.monitor.clone()))
        .layer(cors_layer(origins))
        .with_state(state)
}

/// Builds a pure Organization Data Plane router (SOC, telemetry, agents, policy signing)
/// without SaaS user/auth/licensing state, ensuring full organizational data sovereignty.
pub fn build_org_router(monitor: crate::access::Monitor) -> Router {
    build_org_router_with_origins(monitor, cors_origins_from_env())
}

pub fn build_org_router_with_origins(
    monitor: crate::access::Monitor,
    origins: Vec<HeaderValue>,
) -> Router {
    Router::new()
        .nest("/api/v1", api::desktop_defense_routes::router())
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
        .layer(axum::Extension(monitor))
        .layer(cors_layer(origins))
}

/// Serves the pure Organization Data Plane router on the given TCP listener.
pub async fn serve_org_router(
    listener: tokio::net::TcpListener,
    monitor: crate::access::Monitor,
) -> std::io::Result<()> {
    let router = build_org_router(monitor);
    axum::serve(listener, router).await
}
pub mod access;

struct MonitoringSecurity;
impl utoipa::Modify for MonitoringSecurity {
    fn modify(&self, api: &mut utoipa::openapi::OpenApi) {
        use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
        if let Some(components) = api.components.as_mut() {
            components.add_security_scheme(
                "monitoring_key",
                SecurityScheme::Http(Http::new(HttpAuthScheme::Bearer)),
            );
        }
    }
}
