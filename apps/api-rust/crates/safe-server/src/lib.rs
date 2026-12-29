pub mod api;
pub mod state;

use axum::Router;
use safe_entitlements::{ModuleDescriptor, ModuleId, ModuleRegistry};
use state::AppState;
use tower_http::cors::{Any, CorsLayer};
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
    paths(
        api::health_routes::health_check,
        api::entitlement_routes::get_entitlements,
        api::license_routes::get_license_state,
        api::license_routes::activate_license,
        api::desktop_defense_routes::list_devices,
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
        api::entitlement_routes::CompiledModuleDto,
        api::entitlement_routes::OrganizationEntitlementsDto,
        api::license_routes::ActivateLicenseRequest,
        api::license_routes::LicenseStateResponse,
        api::mobile_shield_routes::ScamAnalyzeRequest,
        api::mobile_shield_routes::LinkCheckRequest,
        api::mobile_shield_routes::LinkCheckResponse,
        api::mobile_shield_routes::FeedbackRequest,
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

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    Router::new()
        .merge(api::health_routes::router())
        .nest("/api/v1", api::router())
        .layer(cors)
        .with_state(state)
}
