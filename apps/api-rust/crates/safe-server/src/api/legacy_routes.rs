use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::{DateTime, Utc};
use safe_infra::repositories::{
    HeirGrantSummaryDto, LegacyClaimPayload, LegacyHeirDto, LegacyHeirInput, LegacyPlanDto,
    LegacyUnlockRequestDto,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::auth_routes::{extract_claims, map_repo_error};
use crate::state::AppState;

#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LegacyHeirSetupItem {
    pub email: String,
    pub name: String,
    pub share_index: i32,
    pub role: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct SetupLegacyRequest {
    pub mode: String,
    pub wrapped_vmk: String,
    pub wrapped_vmk_nonce: String,
    pub share_c_ciphertext: Option<String>,
    pub silence_days: Option<i32>,
    pub grace_hours: Option<i32>,
    pub heirs: Vec<LegacyHeirSetupItem>,
    #[serde(default)]
    pub manifest_json: Option<String>,
    #[serde(default)]
    pub manifest_mqg1: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyHeirResponse {
    pub id: String,
    pub email: String,
    pub name: String,
    pub share_index: i32,
    pub role: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyUnlockRequestResponse {
    pub id: String,
    pub plan_id: String,
    pub heir_email: String,
    pub verification_method: String,
    pub status: String,
    pub owner_was_active: bool,
    pub unlock_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyPlanResponse {
    pub id: String,
    pub mode: String,
    pub threshold: i32,
    pub total_shares: i32,
    pub silence_days: i32,
    pub grace_hours: i32,
    pub last_owner_heartbeat_at: DateTime<Utc>,
    pub status: String,
    pub key_version: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_mqg1: Option<String>,
    pub heirs: Vec<LegacyHeirResponse>,
    pub pending_requests: Vec<LegacyUnlockRequestResponse>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyOwnerPlanEnvelope {
    pub plan: Option<LegacyPlanResponse>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyGrantsEnvelope {
    pub grants: Vec<HeirGrantSummaryResponse>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct HeirGrantSummaryResponse {
    pub plan_id: String,
    pub owner_email: String,
    pub mode: String,
    pub share_index: i32,
    pub role: String,
    pub silence_days: i32,
    pub grace_hours: i32,
    pub owner_silent_days: i64,
    pub latest_request: Option<LegacyUnlockRequestResponse>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct PlanActionRequest {
    pub plan_id: String,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct RejectUnlockRequest {
    pub request_id: String,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyClaimResponse {
    pub plan_id: String,
    pub status: String,
    pub unlock_at: DateTime<Utc>,
    pub owner_was_active: bool,
    pub wrapped_vmk: Option<String>,
    pub wrapped_vmk_nonce: Option<String>,
    pub share_c_ciphertext: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_json: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_mqg1: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner_identity_mqv1_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct LegacyOkResponse {
    pub ok: bool,
}

fn map_plan(plan: LegacyPlanDto) -> LegacyPlanResponse {
    LegacyPlanResponse {
        id: plan.id,
        mode: plan.mode,
        threshold: plan.threshold,
        total_shares: plan.total_shares,
        silence_days: plan.silence_days,
        grace_hours: plan.grace_hours,
        last_owner_heartbeat_at: plan.last_owner_heartbeat_at,
        status: plan.status,
        key_version: plan.key_version,
        manifest_json: plan.manifest_json,
        manifest_mqg1: plan.manifest_mqg1,
        heirs: plan.heirs.into_iter().map(map_heir).collect(),
        pending_requests: plan.pending_requests.into_iter().map(map_req).collect(),
        created_at: plan.created_at,
    }
}

fn map_heir(h: LegacyHeirDto) -> LegacyHeirResponse {
    LegacyHeirResponse {
        id: h.id,
        email: h.email,
        name: h.name,
        share_index: h.share_index,
        role: h.role,
        status: h.status,
    }
}

fn map_req(r: LegacyUnlockRequestDto) -> LegacyUnlockRequestResponse {
    LegacyUnlockRequestResponse {
        id: r.id,
        plan_id: r.plan_id,
        heir_email: r.heir_email,
        verification_method: r.verification_method,
        status: r.status,
        owner_was_active: r.owner_was_active,
        unlock_at: r.unlock_at,
        created_at: r.created_at,
    }
}

fn map_grant(g: HeirGrantSummaryDto) -> HeirGrantSummaryResponse {
    HeirGrantSummaryResponse {
        plan_id: g.plan_id,
        owner_email: g.owner_email,
        mode: g.mode,
        share_index: g.share_index,
        role: g.role,
        silence_days: g.silence_days,
        grace_hours: g.grace_hours,
        owner_silent_days: g.owner_silent_days,
        latest_request: g.latest_request.map(map_req),
    }
}

fn map_claim(c: LegacyClaimPayload) -> LegacyClaimResponse {
    LegacyClaimResponse {
        plan_id: c.plan_id,
        status: c.status,
        unlock_at: c.unlock_at,
        owner_was_active: c.owner_was_active,
        wrapped_vmk: c.wrapped_vmk,
        wrapped_vmk_nonce: c.wrapped_vmk_nonce,
        share_c_ciphertext: c.share_c_ciphertext,
        manifest_json: c.manifest_json,
        manifest_mqg1: c.manifest_mqg1,
        owner_identity_mqv1_hex: c.owner_identity_mqv1_hex,
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/vault/legacy/plan",
    responses((status = 200, body = LegacyOwnerPlanEnvelope))
)]
pub async fn get_legacy_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LegacyOwnerPlanEnvelope>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let plan = state
        .legacy
        .get_owner_plan(claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(LegacyOwnerPlanEnvelope {
        plan: plan.map(map_plan),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/setup",
    request_body = SetupLegacyRequest,
    responses((status = 200, body = LegacyPlanResponse))
)]
pub async fn setup_legacy_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SetupLegacyRequest>,
) -> Result<Json<LegacyPlanResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let heirs = payload
        .heirs
        .into_iter()
        .map(|h| LegacyHeirInput {
            email: h.email,
            name: h.name,
            share_index: h.share_index,
            role: h.role,
        })
        .collect();

    let plan = state
        .legacy
        .setup_plan_with_manifest(
            claims.sub,
            claims.org_id,
            payload.mode,
            payload.wrapped_vmk,
            payload.wrapped_vmk_nonce,
            payload.share_c_ciphertext,
            payload.silence_days.unwrap_or(60),
            payload.grace_hours.unwrap_or(72),
            heirs,
            payload.manifest_json,
            payload.manifest_mqg1,
        )
        .await
        .map_err(map_repo_error)?;

    let email_svc = state.email.clone();
    let mode_label = plan.mode.clone();
    let owner_label = claims.sub.to_string();
    let heir_targets: Vec<(String, String)> = plan
        .heirs
        .iter()
        .map(|h| (h.email.clone(), h.name.clone()))
        .collect();
    tokio::spawn(async move {
        for (heir_email, heir_name) in heir_targets {
            if let Err(err) = email_svc
                .send_legacy_heir_invite(&heir_email, &heir_name, &owner_label, &mode_label)
                .await
            {
                tracing::warn!(email = %heir_email, error = %err, "Failed to send legacy heir invite");
            }
        }
    });

    Ok(Json(map_plan(plan)))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/heartbeat",
    responses((status = 200, body = LegacyOkResponse))
)]
pub async fn legacy_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LegacyOkResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .legacy
        .record_heartbeat(claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(LegacyOkResponse { ok: true }))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/revoke",
    request_body = PlanActionRequest,
    responses((status = 200, body = LegacyOkResponse))
)]
pub async fn revoke_legacy_plan(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<PlanActionRequest>,
) -> Result<Json<LegacyOkResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .legacy
        .revoke_plan(claims.sub, &payload.plan_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(LegacyOkResponse { ok: true }))
}

#[utoipa::path(
    get,
    path = "/api/v1/vault/legacy/grants",
    responses((status = 200, body = LegacyGrantsEnvelope))
)]
pub async fn list_legacy_grants(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<LegacyGrantsEnvelope>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let grants = state
        .legacy
        .list_heir_grants(claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(LegacyGrantsEnvelope {
        grants: grants.into_iter().map(map_grant).collect(),
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/request-unlock",
    request_body = PlanActionRequest,
    responses((status = 200, body = LegacyClaimResponse))
)]
pub async fn request_legacy_unlock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<PlanActionRequest>,
) -> Result<Json<LegacyClaimResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let res = state
        .legacy
        .request_unlock(claims.sub, &payload.plan_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(map_claim(res)))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/reject",
    request_body = RejectUnlockRequest,
    responses((status = 200, body = LegacyOkResponse))
)]
pub async fn reject_legacy_unlock(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<RejectUnlockRequest>,
) -> Result<Json<LegacyOkResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .legacy
        .reject_unlock(claims.sub, &payload.request_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(LegacyOkResponse { ok: true }))
}

#[utoipa::path(
    post,
    path = "/api/v1/vault/legacy/claim",
    request_body = PlanActionRequest,
    responses((status = 200, body = LegacyClaimResponse))
)]
pub async fn claim_legacy_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<PlanActionRequest>,
) -> Result<Json<LegacyClaimResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let res = state
        .legacy
        .claim_share(claims.sub, &payload.plan_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(map_claim(res)))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/vault/legacy/plan", get(get_legacy_plan))
        .route("/vault/legacy/setup", post(setup_legacy_plan))
        .route("/vault/legacy/heartbeat", post(legacy_heartbeat))
        .route("/vault/legacy/revoke", post(revoke_legacy_plan))
        .route("/vault/legacy/grants", get(list_legacy_grants))
        .route("/vault/legacy/request-unlock", post(request_legacy_unlock))
        .route("/vault/legacy/reject", post(reject_legacy_unlock))
        .route("/vault/legacy/claim", post(claim_legacy_share))
}
