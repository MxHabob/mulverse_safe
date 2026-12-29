use axum::{
    Json, Router,
    http::StatusCode,
    routing::{get, post},
};
use safe_domain::entities::security::{ScamAnalysisResult, SignedRuleBundle};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct ScamAnalyzeRequest {
    pub channel: String,
    pub content: String,
    pub sender: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct LinkCheckRequest {
    pub url: String,
    pub source: String,
}

#[derive(Serialize, ToSchema)]
pub struct LinkCheckResponse {
    pub url: String,
    pub is_phishing: bool,
    pub is_lookalike_domain: bool,
    pub matched_brand: Option<String>,
    pub risk_score: u8,
    pub action: String,
}

#[derive(Deserialize, ToSchema)]
pub struct FeedbackRequest {
    pub target_id: String,
    pub verdict: String,
    pub notes: Option<String>,
}

// Keep each endpoint unavailable until its analysis or persistence provider is ready.
// Clients must never interpret a placeholder as a successful safety decision.
type Unavailable = (StatusCode, Json<serde_json::Value>);

fn unavailable(code: &'static str) -> Unavailable {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "code": code })),
    )
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/scam/analyze",
    request_body = ScamAnalyzeRequest,
    responses(
        (status = 200, description = "Scam & AI risk analysis result", body = ScamAnalysisResult),
        (status = 503, description = "Service unavailable", body = Object)
    )
)]
pub async fn analyze_scam(
    Json(_payload): Json<ScamAnalyzeRequest>,
) -> Result<Json<ScamAnalysisResult>, Unavailable> {
    Err(unavailable("analysis_unavailable"))
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/links/check",
    request_body = LinkCheckRequest,
    responses(
        (status = 200, description = "Phishing & lookalike domain check", body = LinkCheckResponse),
        (status = 503, description = "Service unavailable", body = Object)
    )
)]
pub async fn check_link(
    Json(_payload): Json<LinkCheckRequest>,
) -> Result<Json<LinkCheckResponse>, Unavailable> {
    Err(unavailable("analysis_unavailable"))
}

#[utoipa::path(
    get,
    path = "/api/v1/mobile/rules/latest",
    responses(
        (status = 200, description = "Latest Ed25519-signed protection rule bundle", body = SignedRuleBundle),
        (status = 503, description = "Service unavailable", body = Object)
    )
)]
pub async fn get_latest_rules() -> Result<Json<SignedRuleBundle>, Unavailable> {
    Err(unavailable("rules_unavailable"))
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/feedback",
    request_body = FeedbackRequest,
    responses(
        (status = 200, description = "Feedback recorded for adaptive engine"),
        (status = 503, description = "Service unavailable", body = Object)
    )
)]
pub async fn submit_feedback(
    Json(_payload): Json<FeedbackRequest>,
) -> Result<Json<serde_json::Value>, Unavailable> {
    Err(unavailable("feedback_unavailable"))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mobile/scam/analyze", post(analyze_scam))
        .route("/mobile/links/check", post(check_link))
        .route("/mobile/rules/latest", get(get_latest_rules))
        .route("/mobile/feedback", post(submit_feedback))
}
