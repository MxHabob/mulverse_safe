use axum::{Json, Router, routing::get};
use serde::Serialize;
use utoipa::ToSchema;
use uuid::Uuid;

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
        (status = 200, description = "Active module entitlements", body = OrganizationEntitlementsDto)
    )
)]
pub async fn get_entitlements() -> Json<OrganizationEntitlementsDto> {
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

    let enabled_modules = compiled_modules.iter().map(|m| m.id.clone()).collect();

    Json(OrganizationEntitlementsDto {
        organization_id: Uuid::nil(),
        compiled_modules,
        enabled_modules,
    })
}

pub fn router() -> Router<AppState> {
    Router::new().route("/entitlements", get(get_entitlements))
}
