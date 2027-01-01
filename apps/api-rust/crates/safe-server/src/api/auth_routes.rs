use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use safe_infra::repositories::{
    AccessClaims, AuthSessionResult, EmailCodeChallengeResult, RepoError, UserOrganizationSummary,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::state::AppState;

#[derive(Deserialize, ToSchema)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub display_name: String,
    pub organization_name: String,
}

#[derive(Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
}

#[derive(Deserialize, ToSchema)]
pub struct RefreshRequest {
    pub refresh_token: String,
}

#[derive(Deserialize, ToSchema)]
pub struct EmailCodeRequest {
    pub email: String,
}

#[derive(Serialize, ToSchema)]
pub struct EmailCodeResponse {
    pub sent: bool,
    pub expires_in_seconds: u64,
    pub dev_code: Option<String>,
}

impl From<EmailCodeChallengeResult> for EmailCodeResponse {
    fn from(v: EmailCodeChallengeResult) -> Self {
        Self {
            sent: v.sent,
            expires_in_seconds: v.expires_in_seconds,
            dev_code: v.dev_code,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct EmailVerifyRequest {
    pub email: String,
    pub code: String,
    pub display_name: Option<String>,
    pub organization_name: Option<String>,
    #[serde(default)]
    pub totp_code: Option<String>,
}

#[derive(Serialize, ToSchema)]
pub struct OrganizationSummaryDto {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: String,
    pub plan_tier: String,
}

impl From<UserOrganizationSummary> for OrganizationSummaryDto {
    fn from(v: UserOrganizationSummary) -> Self {
        Self {
            id: v.id,
            name: v.name,
            slug: v.slug,
            role: v.role,
            plan_tier: v.plan_tier,
        }
    }
}

#[derive(Deserialize, ToSchema)]
pub struct CreateOrganizationRequest {
    pub name: String,
}

#[derive(Deserialize, ToSchema)]
pub struct SwitchOrganizationRequest {
    pub organization_id: Uuid,
}

#[derive(Serialize, ToSchema)]
pub struct AuthSessionResponse {
    pub access_token: String,
    pub refresh_token: String,
    pub user_id: Uuid,
    pub organization_id: Uuid,
    pub role: String,
    pub display_name: String,
    pub email: String,
}

#[derive(Serialize, ToSchema)]
pub struct AuthMeResponse {
    pub user_id: Uuid,
    pub organization_id: Uuid,
    pub role: String,
    pub session_id: Uuid,
}

impl From<AuthSessionResult> for AuthSessionResponse {
    fn from(v: AuthSessionResult) -> Self {
        Self {
            access_token: v.access_token,
            refresh_token: v.refresh_token,
            user_id: v.user_id,
            organization_id: v.organization_id,
            role: v.role,
            display_name: v.display_name,
            email: v.email,
        }
    }
}

pub fn map_repo_error(err: RepoError) -> (StatusCode, Json<serde_json::Value>) {
    let (status, code, msg) = match err {
        RepoError::Conflict(m) => (StatusCode::CONFLICT, "conflict", m),
        RepoError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m),
        RepoError::Validation(m) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error", m),
        RepoError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
        RepoError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error", m),
    };
    (
        status,
        Json(serde_json::json!({ "code": code, "message": msg })),
    )
}

async fn acquire_kdf_permit(
    state: &AppState,
) -> Result<safe_crypto::admission::AdmissionPermit, (StatusCode, Json<serde_json::Value>)> {
    state.kdf_admission.acquire().await.map_err(|err| {
        (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "code": "kdf_busy",
                "message": err.to_string(),
            })),
        )
    })
}

pub fn extract_claims(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AccessClaims, (StatusCode, Json<serde_json::Value>)> {
    let auth = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or_else(|| {
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "code": "unauthorized", "message": "Missing bearer token" })),
            )
        })?;
    state.auth.verify_access_token(auth).map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/register",
    request_body = RegisterRequest,
    responses(
        (status = 403, description = "Direct unverified registration is disabled; use email OTP verification"),
        (status = 429, description = "Server KDF queue full; retry later")
    )
)]
pub async fn register(
    State(state): State<AppState>,
    Json(_payload): Json<RegisterRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    let _permit = acquire_kdf_permit(&state).await?;
    Err((
        StatusCode::FORBIDDEN,
        Json(serde_json::json!({
            "code": "direct_registration_disabled",
            "message": "Direct registration is disabled. Verify your email via /api/v1/auth/email/request-code and /api/v1/auth/email/verify-code."
        })),
    ))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "Authenticated session", body = AuthSessionResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 429, description = "Server KDF queue full; retry later")
    )
)]
pub async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    let _permit = acquire_kdf_permit(&state).await?;
    state
        .auth
        .login_with_2fa(
            &payload.email,
            &payload.password,
            payload.totp_code.as_deref(),
        )
        .await
        .map(Into::into)
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/refresh",
    request_body = RefreshRequest,
    responses(
        (status = 200, description = "Rotated session tokens", body = AuthSessionResponse),
        (status = 401, description = "Invalid or reused refresh token")
    )
)]
pub async fn refresh(
    State(state): State<AppState>,
    Json(payload): Json<RefreshRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    state
        .auth
        .refresh(&payload.refresh_token)
        .await
        .map(Into::into)
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    responses((status = 200, description = "Session revoked"))
)]
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .logout(claims.sid)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "revoked": true })))
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/me",
    responses(
        (status = 200, description = "Active session identity", body = AuthMeResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<AuthMeResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    Ok(Json(AuthMeResponse {
        user_id: claims.sub,
        organization_id: claims.org_id,
        role: claims.role,
        session_id: claims.sid,
    }))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/email/request-code",
    request_body = EmailCodeRequest,
    responses(
        (status = 200, description = "Email OTP code issued", body = EmailCodeResponse),
        (status = 422, description = "Invalid email")
    )
)]
pub async fn request_email_code(
    State(state): State<AppState>,
    Json(payload): Json<EmailCodeRequest>,
) -> Result<Json<EmailCodeResponse>, (StatusCode, Json<serde_json::Value>)> {
    let key = payload.email.trim().to_lowercase();
    if !state.otp_limiter.check_and_record(&key).await {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "rate_limited",
                "message": "Too many verification requests. Please wait a few minutes."
            })),
        ));
    }

    let (challenge, code) = state
        .auth
        .issue_email_code(&payload.email)
        .await
        .map_err(map_repo_error)?;

    if let Err(err) = state.email.send_otp_code(&key, &code, 10).await {
        tracing::error!(email = %key, error = %err, "Failed to send OTP email");
        if state.email.is_live_provider() {
            return Err((
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "error": "email_delivery_failed",
                    "message": format!("Failed to deliver verification email: {err}")
                })),
            ));
        }
    }

    Ok(Json(challenge.into()))
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/email/verify-code",
    request_body = EmailVerifyRequest,
    responses(
        (status = 200, description = "Authenticated session", body = AuthSessionResponse),
        (status = 401, description = "Invalid or expired code"),
        (status = 429, description = "Server KDF queue full; retry later")
    )
)]
pub async fn verify_email_code(
    State(state): State<AppState>,
    Json(payload): Json<EmailVerifyRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    let _permit = acquire_kdf_permit(&state).await?;
    state
        .auth
        .verify_email_code_with_2fa(
            &payload.email,
            &payload.code,
            payload.display_name.as_deref(),
            payload.organization_name.as_deref(),
            payload.totp_code.as_deref(),
        )
        .await
        .map(Into::into)
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    get,
    path = "/api/v1/auth/organizations",
    responses(
        (status = 200, description = "User organizations", body = Vec<OrganizationSummaryDto>),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn list_organizations(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OrganizationSummaryDto>>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .list_user_organizations(claims.sub)
        .await
        .map(|list| list.into_iter().map(Into::into).collect())
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/organizations",
    request_body = CreateOrganizationRequest,
    responses(
        (status = 200, description = "Created organization and switched session", body = AuthSessionResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn create_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<CreateOrganizationRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .create_organization(claims.sub, &payload.name)
        .await
        .map(Into::into)
        .map(Json)
        .map_err(map_repo_error)
}

#[utoipa::path(
    post,
    path = "/api/v1/auth/organizations/switch",
    request_body = SwitchOrganizationRequest,
    responses(
        (status = 200, description = "Switched active organization session", body = AuthSessionResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn switch_organization(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<SwitchOrganizationRequest>,
) -> Result<Json<AuthSessionResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .switch_organization(claims.sub, payload.organization_id)
        .await
        .map(Into::into)
        .map(Json)
        .map_err(map_repo_error)
}

#[derive(Deserialize)]
pub struct TotpCodeRequest {
    pub code: String,
}

#[derive(Serialize)]
pub struct TotpStatusResponse {
    pub enabled: bool,
}

#[derive(Serialize)]
pub struct TotpSetupResponse {
    pub secret: String,
    pub otpauth_url: String,
}

#[derive(Serialize)]
pub struct UserSessionDto {
    pub id: String,
    pub organization_id: String,
    pub device_name: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub is_current: bool,
}

pub async fn get_2fa_status(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TotpStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let enabled = state
        .auth
        .get_2fa_status(claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(TotpStatusResponse { enabled }))
}

pub async fn setup_2fa(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<TotpSetupResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let (secret, otpauth_url) = state
        .auth
        .setup_2fa(claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(TotpSetupResponse {
        secret,
        otpauth_url,
    }))
}

pub async fn enable_2fa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<TotpStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .enable_2fa(claims.sub, &payload.code)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(TotpStatusResponse { enabled: true }))
}

pub async fn disable_2fa(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<TotpCodeRequest>,
) -> Result<Json<TotpStatusResponse>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .disable_2fa(claims.sub, &payload.code)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(TotpStatusResponse { enabled: false }))
}

pub async fn list_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<UserSessionDto>>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let rows = state
        .auth
        .list_sessions(claims.sub, claims.sid)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| UserSessionDto {
                id: r.id,
                organization_id: r.organization_id,
                device_name: r.device_name,
                created_at: r.created_at,
                expires_at: r.expires_at,
                is_current: r.is_current,
            })
            .collect(),
    ))
}

pub async fn revoke_session(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .revoke_session(claims.sub, id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "revoked": true })))
}

pub async fn revoke_other_sessions(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let revoked_count = state
        .auth
        .revoke_other_sessions(claims.sub, claims.sid)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "revoked_count": revoked_count })))
}

#[derive(Serialize)]
pub struct OrganizationMemberDto {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Deserialize)]
pub struct AddMemberRequest {
    pub email: String,
    pub role: String,
}

#[derive(Deserialize)]
pub struct UpdateMemberRoleRequest {
    pub role: String,
}

pub async fn list_organization_members(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<OrganizationMemberDto>>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let rows = state
        .auth
        .list_organization_members(claims.org_id, claims.sub)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| OrganizationMemberDto {
                user_id: r.user_id,
                email: r.email,
                display_name: r.display_name,
                role: r.role,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

pub async fn add_organization_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AddMemberRequest>,
) -> Result<Json<OrganizationMemberDto>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    let m = state
        .auth
        .add_organization_member(claims.org_id, claims.sub, &payload.email, &payload.role)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(OrganizationMemberDto {
        user_id: m.user_id,
        email: m.email,
        display_name: m.display_name,
        role: m.role,
        created_at: m.created_at,
    }))
}

pub async fn update_organization_member_role(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(user_id): axum::extract::Path<Uuid>,
    Json(payload): Json<UpdateMemberRoleRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .update_organization_member_role(claims.org_id, claims.sub, user_id, &payload.role)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "updated": true })))
}

pub async fn remove_organization_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    axum::extract::Path(user_id): axum::extract::Path<Uuid>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let claims = extract_claims(&state, &headers)?;
    state
        .auth
        .remove_organization_member(claims.org_id, claims.sub, user_id)
        .await
        .map_err(map_repo_error)?;
    Ok(Json(serde_json::json!({ "removed": true })))
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/auth/refresh", post(refresh))
        .route("/auth/logout", post(logout))
        .route("/auth/me", get(me))
        .route("/auth/email/request-code", post(request_email_code))
        .route("/auth/email/verify-code", post(verify_email_code))
        .route("/auth/2fa/status", get(get_2fa_status))
        .route("/auth/2fa/setup", post(setup_2fa))
        .route("/auth/2fa/enable", post(enable_2fa))
        .route("/auth/2fa/disable", post(disable_2fa))
        .route("/auth/sessions", get(list_sessions))
        .route("/auth/sessions/revoke-others", post(revoke_other_sessions))
        .route("/auth/sessions/:id", axum::routing::delete(revoke_session))
        .route(
            "/auth/organizations/members",
            get(list_organization_members).post(add_organization_member),
        )
        .route(
            "/auth/organizations/members/:user_id",
            axum::routing::patch(update_organization_member_role)
                .delete(remove_organization_member),
        )
        .route(
            "/auth/organizations",
            get(list_organizations).post(create_organization),
        )
        .route("/auth/organizations/switch", post(switch_organization))
}
