use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::state::AppState;

#[derive(Serialize, ToSchema)]
pub struct LicenseStateResponse {
    pub state: String,
    pub installation_id: String,
    pub plan_code: Option<String>,
    pub expires_at: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct ActivateLicenseRequest {
    pub product_key: String,
    pub organization_id: Option<Uuid>,
}

#[utoipa::path(
    get,
    path = "/api/v1/license/state",
    responses(
        (status = 200, description = "Current license state", body = LicenseStateResponse)
    )
)]
pub async fn get_license_state(State(state): State<AppState>) -> Json<LicenseStateResponse> {
    let dto = state.license.current_state_dto();
    Json(LicenseStateResponse {
        state: format!("{:?}", dto.state),
        installation_id: state.license.installation_id(),
        plan_code: dto.plan_name,
        expires_at: dto.valid_until.map(|d| d.to_rfc3339()),
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/license/activate",
    request_body = ActivateLicenseRequest,
    responses(
        (status = 200, description = "License activated", body = LicenseStateResponse),
        (status = 400, description = "Activation failed")
    )
)]
pub async fn activate_license(
    State(state): State<AppState>,
    Json(payload): Json<ActivateLicenseRequest>,
) -> Result<Json<LicenseStateResponse>, (StatusCode, String)> {
    let org_id = payload.organization_id.unwrap_or_else(Uuid::new_v4);
    match state
        .license
        .activate_product_key(&payload.product_key, org_id)
        .await
    {
        Ok(_) => {}
        Err(safe_domain::errors::DomainError::LicenseKeyRequiresClaim) => {
            let profile = safe_domain::entities::license::TrialOrganizationProfile {
                id: org_id,
                name: "Workspace".to_string(),
                name_ar: None,
                slug: org_id.to_string(),
                institution_type: "enterprise".to_string(),
                organization_size: None,
                educational_track: None,
                country_code: None,
                country_name: None,
                region_name: None,
                city: None,
                admin_name: None,
                admin_email: None,
                admin_phone: None,
            };
            state
                .license
                .redeem_product_key(&payload.product_key, profile)
                .await
                .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;
        }
        Err(err) => return Err((StatusCode::BAD_REQUEST, err.to_string())),
    }

    let dto = state.license.current_state_dto();
    Ok(Json(LicenseStateResponse {
        state: format!("{:?}", dto.state),
        installation_id: state.license.installation_id(),
        plan_code: dto.plan_name,
        expires_at: dto.valid_until.map(|d| d.to_rfc3339()),
    }))
}

#[derive(Deserialize, ToSchema)]
pub struct RefreshLicenseRequest {
    pub organization_id: Option<Uuid>,
}

pub async fn refresh_license(
    State(state): State<AppState>,
    Json(payload): Json<RefreshLicenseRequest>,
) -> Result<Json<LicenseStateResponse>, (StatusCode, String)> {
    state
        .license
        .refresh(payload.organization_id)
        .await
        .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;

    let dto = state.license.current_state_dto();
    Ok(Json(LicenseStateResponse {
        state: format!("{:?}", dto.state),
        installation_id: state.license.installation_id(),
        plan_code: dto.plan_name,
        expires_at: dto.valid_until.map(|d| d.to_rfc3339()),
    }))
}

pub async fn deactivate_license(
    State(state): State<AppState>,
) -> Result<Json<LicenseStateResponse>, (StatusCode, String)> {
    state
        .license
        .deactivate()
        .await
        .map_err(|err| (StatusCode::BAD_REQUEST, err.to_string()))?;

    let dto = state.license.current_state_dto();
    Ok(Json(LicenseStateResponse {
        state: format!("{:?}", dto.state),
        installation_id: state.license.installation_id(),
        plan_code: dto.plan_name,
        expires_at: dto.valid_until.map(|d| d.to_rfc3339()),
    }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/license/state", get(get_license_state))
        .route("/license/activate", post(activate_license))
        .route("/license/refresh", post(refresh_license))
        .route("/license/deactivate", post(deactivate_license))
}
