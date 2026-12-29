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
    state
        .license
        .activate_product_key(&payload.product_key, org_id)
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
}
