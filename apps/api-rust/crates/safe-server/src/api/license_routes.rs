use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use safe_infra::repositories::AccessClaims;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth_routes::extract_claims;
use crate::state::AppState;

type ApiError = (StatusCode, Json<serde_json::Value>);

fn api_error(status: StatusCode, code: &str, message: impl Into<String>) -> ApiError {
    (
        status,
        Json(serde_json::json!({ "code": code, "message": message.into() })),
    )
}

fn require_license_admin(claims: &AccessClaims) -> Result<(), ApiError> {
    if matches!(claims.role.to_ascii_lowercase().as_str(), "owner" | "admin") {
        Ok(())
    } else {
        Err(api_error(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Owner or admin role is required to manage licenses",
        ))
    }
}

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
        (status = 200, description = "Current license state", body = LicenseStateResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn get_license_state(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LicenseStateResponse>, ApiError> {
    let _claims = extract_claims(&state, &headers)?;
    let dto = state.license.current_state_dto();
    Ok(Json(LicenseStateResponse {
        state: format!("{:?}", dto.state),
        installation_id: state.license.installation_id(),
        plan_code: dto.plan_name,
        expires_at: dto.valid_until.map(|d| d.to_rfc3339()),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/license/activate",
    request_body = ActivateLicenseRequest,
    responses(
        (status = 200, description = "License activated", body = LicenseStateResponse),
        (status = 400, description = "Activation failed"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    )
)]
pub async fn activate_license(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<ActivateLicenseRequest>,
) -> Result<Json<LicenseStateResponse>, ApiError> {
    let claims = extract_claims(&state, &headers)?;
    require_license_admin(&claims)?;
    if let Some(req_org) = payload.organization_id
        && req_org != claims.org_id
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "org_mismatch",
            "Cannot activate a license for another organization",
        ));
    }
    let org_id = claims.org_id;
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
                .map_err(|err| {
                    api_error(
                        StatusCode::BAD_REQUEST,
                        "activation_failed",
                        err.to_string(),
                    )
                })?;
        }
        Err(err) => {
            return Err(api_error(
                StatusCode::BAD_REQUEST,
                "activation_failed",
                err.to_string(),
            ));
        }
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
    headers: HeaderMap,
    Json(payload): Json<RefreshLicenseRequest>,
) -> Result<Json<LicenseStateResponse>, ApiError> {
    let claims = extract_claims(&state, &headers)?;
    require_license_admin(&claims)?;
    if let Some(req_org) = payload.organization_id
        && req_org != claims.org_id
    {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "org_mismatch",
            "Cannot refresh a license for another organization",
        ));
    }
    state
        .license
        .refresh(Some(claims.org_id))
        .await
        .map_err(|err| api_error(StatusCode::BAD_REQUEST, "refresh_failed", err.to_string()))?;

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
    headers: HeaderMap,
) -> Result<Json<LicenseStateResponse>, ApiError> {
    let claims = extract_claims(&state, &headers)?;
    require_license_admin(&claims)?;
    state.license.deactivate().await.map_err(|err| {
        api_error(
            StatusCode::BAD_REQUEST,
            "deactivation_failed",
            err.to_string(),
        )
    })?;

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
