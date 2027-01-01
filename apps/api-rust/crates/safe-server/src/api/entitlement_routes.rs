use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::get,
};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth_routes::extract_claims;
use crate::state::AppState;

#[derive(Serialize, ToSchema)]
pub struct CompiledModuleDto {
    pub id: String,
    pub display_name: String,
    pub route_prefix: String,
    pub mandatory: bool,
}

#[derive(Serialize, ToSchema)]
pub struct OrganizationEntitlementsDto {
    pub organization_id: Uuid,
    pub compiled_modules: Vec<CompiledModuleDto>,
    pub enabled_modules: Vec<String>,
}

#[utoipa::path(
    get,
    path = "/api/v1/entitlements",
    responses(
        (status = 200, description = "Active module entitlements", body = OrganizationEntitlementsDto),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn get_entitlements(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<OrganizationEntitlementsDto>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let registry = crate::compiled_module_registry();
    let compiled_modules: Vec<CompiledModuleDto> = registry
        .list()
        .into_iter()
        .map(|m| CompiledModuleDto {
            id: m.id.as_str().to_string(),
            display_name: m.display_name.to_string(),
            route_prefix: m.route_prefix.to_string(),
            mandatory: m.mandatory,
        })
        .collect();

    let dto = state.license.current_state_dto();
    let enabled_modules = if !dto.state.is_operational() {
        Vec::new()
    } else if !dto.enabled_features.is_empty() {
        compiled_modules
            .iter()
            .filter(|m| m.mandatory || dto.enabled_features.iter().any(|f| f == &m.id))
            .map(|m| m.id.clone())
            .collect()
    } else {
        compiled_modules.iter().map(|m| m.id.clone()).collect()
    };

    Ok(Json(OrganizationEntitlementsDto {
        organization_id: claims.org_id,
        compiled_modules,
        enabled_modules,
    }))
}

pub fn router() -> Router<AppState> {
    Router::new().route("/entitlements", get(get_entitlements))
}
