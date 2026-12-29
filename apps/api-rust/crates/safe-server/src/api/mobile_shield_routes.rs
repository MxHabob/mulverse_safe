use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use safe_domain::entities::security::{ScamAnalysisResult, SignedRuleBundle};
use serde::Deserialize;
use utoipa::ToSchema;
use uuid::Uuid;

use super::auth_routes::map_repo_error;
use crate::state::AppState;
use safe_app::review::analyze;

#[derive(Deserialize, ToSchema)]
pub struct ScamAnalyzeRequest {
    pub channel: String,
    pub content: String,
    pub consent: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct LinkCheckRequest {
    pub url: String,
    pub consent: bool,
}

#[derive(Deserialize, ToSchema)]
pub struct FeedbackRequest {
    pub target_id: String,
    pub verdict: String,
    pub notes: Option<String>,
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/scam/analyze",
    request_body = ScamAnalyzeRequest,
    responses(
        (status = 200, description = "Heuristic risk assessment", body = ScamAnalysisResult),
        (status=403,description="Per-request consent required"),
        (status=422,description="Unsupported or empty input")
    )
)]
pub async fn analyze_scam(
    Json(payload): Json<ScamAnalyzeRequest>,
) -> Result<Json<ScamAnalysisResult>, StatusCode> {
    if !payload.consent {
        return Err(StatusCode::FORBIDDEN);
    }
    analyze(&payload.channel, &payload.content)
        .map(Json)
        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/links/check",
    request_body = LinkCheckRequest,
    responses(
        (status = 200, description = "URL structure assessment", body = ScamAnalysisResult),
        (status=403,description="Per-request consent required"),
        (status=422,description="Unsupported or empty input")
    )
)]
pub async fn check_link(
    Json(payload): Json<LinkCheckRequest>,
) -> Result<Json<ScamAnalysisResult>, StatusCode> {
    if !payload.consent {
        return Err(StatusCode::FORBIDDEN);
    }
    analyze("link", &payload.url)
        .map(Json)
        .ok_or(StatusCode::UNPROCESSABLE_ENTITY)
}

#[utoipa::path(
    get,
    path = "/api/v1/mobile/rules/latest",
    responses(
        (status = 200, description = "Latest Ed25519-signed protection rule bundle", body = SignedRuleBundle)
    )
)]
pub async fn get_latest_rules(
    State(state): State<AppState>,
) -> Result<Json<SignedRuleBundle>, (StatusCode, Json<serde_json::Value>)> {
    state
        .mobile
        .latest_rule_bundle()
        .await
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/feedback",
    request_body = FeedbackRequest,
    responses(
        (status = 200, description = "Feedback recorded for adaptive engine")
    )
)]
pub async fn submit_feedback(
    State(state): State<AppState>,
    Json(payload): Json<FeedbackRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let id = state
        .mobile
        .record_feedback(
            Uuid::nil(),
            &payload.target_id,
            &payload.verdict,
            payload.notes.as_deref(),
        )
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "accepted": true, "id": id })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mobile/scam/analyze", post(analyze_scam))
        .route("/mobile/links/check", post(check_link))
        .route("/mobile/rules/latest", get(get_latest_rules))
        .route("/mobile/feedback", post(submit_feedback))
        .layer(axum::extract::DefaultBodyLimit::max(52_000))
}
