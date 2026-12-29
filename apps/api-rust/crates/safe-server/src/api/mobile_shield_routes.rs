use axum::{
    Json, Router,
    routing::{get, post},
};
use chrono::Utc;
use safe_domain::entities::security::{
    ScamAnalysisResult, SignedRuleBundle, ThreatSeverity,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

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

#[utoipa::path(
    post,
    path = "/api/v1/mobile/scam/analyze",
    request_body = ScamAnalyzeRequest,
    responses(
        (status = 200, description = "Scam & AI risk analysis result", body = ScamAnalysisResult)
    )
)]
pub async fn analyze_scam(Json(payload): Json<ScamAnalyzeRequest>) -> Json<ScamAnalysisResult> {
    Json(ScamAnalysisResult {
        id: Uuid::new_v4(),
        channel: payload.channel,
        risk_score: 10,
        severity: ThreatSeverity::Low,
        verdict: "benign".to_string(),
        indicators: Vec::new(),
        analyzed_at: Utc::now(),
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/links/check",
    request_body = LinkCheckRequest,
    responses(
        (status = 200, description = "Phishing & lookalike domain check", body = LinkCheckResponse)
    )
)]
pub async fn check_link(Json(payload): Json<LinkCheckRequest>) -> Json<LinkCheckResponse> {
    Json(LinkCheckResponse {
        url: payload.url,
        is_phishing: false,
        is_lookalike_domain: false,
        matched_brand: None,
        risk_score: 0,
        action: "allow".to_string(),
    })
}

#[utoipa::path(
    get,
    path = "/api/v1/mobile/rules/latest",
    responses(
        (status = 200, description = "Latest Ed25519-signed protection rule bundle", body = SignedRuleBundle)
    )
)]
pub async fn get_latest_rules() -> Json<SignedRuleBundle> {
    Json(SignedRuleBundle {
        version: "2026.12.29.1".to_string(),
        signature_ed25519: String::new(),
        public_key_id: "c1208ae1-6d8f-49bf-adb0-5c639c47c3a5".to_string(),
        rules_count: 0,
        published_at: Utc::now(),
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/mobile/feedback",
    request_body = FeedbackRequest,
    responses(
        (status = 200, description = "Feedback recorded for adaptive engine")
    )
)]
pub async fn submit_feedback(Json(_payload): Json<FeedbackRequest>) -> Json<serde_json::Value> {
    Json(serde_json::json!({ "accepted": true }))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/mobile/scam/analyze", post(analyze_scam))
        .route("/mobile/links/check", post(check_link))
        .route("/mobile/rules/latest", get(get_latest_rules))
        .route("/mobile/feedback", post(submit_feedback))
}
