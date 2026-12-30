use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use rand::RngCore;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::RepoError;
use crate::entities::{
    audit_logs, email_otp_challenges, memberships, organizations, user_sessions, users,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailCodeChallengeResult {
    pub sent: bool,
    pub expires_in_seconds: u64,
    pub dev_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserOrganizationSummary {
    pub id: Uuid,
    pub name: String,
    pub slug: String,
    pub role: String,
    pub plan_tier: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessClaims {
    pub sub: Uuid,
    pub org_id: Uuid,
    pub role: String,
    pub sid: Uuid,
    pub exp: usize,
    pub iat: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionResult {
    pub access_token: String,
    pub refresh_token: String,
    pub user_id: Uuid,
    pub organization_id: Uuid,
    pub role: String,
    pub display_name: String,
    pub email: String,
}

#[derive(Clone)]
pub struct AuthRepository {
    db: DatabaseConnection,
    jwt_secret: Vec<u8>,
}

impl AuthRepository {
    pub fn new(db: DatabaseConnection, jwt_secret: String) -> Self {
        Self {
            db,
            jwt_secret: jwt_secret.into_bytes(),
        }
    }

    fn hash_refresh(raw: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(raw.as_bytes());
        hex::encode(hasher.finalize())
    }

    fn generate_refresh_token() -> String {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    }

    fn issue_access_token(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        role: &str,
        sid: Uuid,
    ) -> Result<String, RepoError> {
        let now = Utc::now();
        let exp = (now + Duration::minutes(15)).timestamp() as usize;
        let claims = AccessClaims {
            sub: user_id,
            org_id,
            role: role.to_string(),
            sid,
            exp,
            iat: now.timestamp() as usize,
        };
        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.jwt_secret),
        )
        .map_err(|e| RepoError::Internal(e.to_string()))
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, RepoError> {
        let data = decode::<AccessClaims>(
            token,
            &DecodingKey::from_secret(&self.jwt_secret),
            &Validation::new(Algorithm::HS256),
        )
        .map_err(|_| RepoError::Unauthorized("Invalid or expired access token".into()))?;
        Ok(data.claims)
    }

    pub async fn register(
        &self,
        email: &str,
        password: &str,
        display_name: &str,
        organization_name: &str,
    ) -> Result<AuthSessionResult, RepoError> {
        let email = email.trim().to_lowercase();
        if !email.contains('@') || password.len() < 8 {
            return Err(RepoError::Validation(
                "Valid email and password (min 8 chars) required".into(),
            ));
        }

        let existing = users::Entity::find()
            .filter(users::Column::Email.eq(&email))
            .one(&self.db)
            .await?;
        if existing.is_some() {
            return Err(RepoError::Conflict("Email already registered".into()));
        }

        let password_hash = bcrypt::hash(password, bcrypt::DEFAULT_COST)
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        let user_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let now = Utc::now().to_rfc3339();
        let slug = format!(
            "{}-{}",
            organization_name
                .to_lowercase()
                .replace(|c: char| !c.is_alphanumeric(), "-"),
            &org_id.to_string()[..8]
        );

        let txn = self.db.begin().await?;

        organizations::ActiveModel {
            id: Set(org_id.to_string()),
            name: Set(organization_name.trim().to_string()),
            slug: Set(slug),
            plan_tier: Set("free".to_string()),
            status: Set("active".to_string()),
            settings_json: Set("{}".to_string()),
            max_seats: Set(5),
            max_devices: Set(10),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
            deleted_at: Set(None),
        }
        .insert(&txn)
        .await?;

        users::ActiveModel {
            id: Set(user_id.to_string()),
            email: Set(email.clone()),
            display_name: Set(display_name.trim().to_string()),
            password_hash: Set(password_hash),
            avatar_url: Set(None),
            locale: Set("ar".to_string()),
            mfa_enabled: Set(0),
            mfa_secret_enc: Set(None),
            email_verified_at: Set(None),
            status: Set("active".to_string()),
            last_login_at: Set(Some(now.clone())),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
            deleted_at: Set(None),
        }
        .insert(&txn)
        .await?;

        memberships::ActiveModel {
            organization_id: Set(org_id.to_string()),
            user_id: Set(user_id.to_string()),
            role: Set("owner".to_string()),
            invited_by: Set(None),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now)),
        }
        .insert(&txn)
        .await?;

        txn.commit().await?;

        self.create_session(user_id, org_id, "owner", display_name.trim(), &email, None)
            .await
    }

    pub async fn login(&self, email: &str, password: &str) -> Result<AuthSessionResult, RepoError> {
        let email = email.trim().to_lowercase();
        let user = users::Entity::find()
            .filter(users::Column::Email.eq(&email))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("Invalid credentials".into()))?;

        let valid = bcrypt::verify(password, &user.password_hash)
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        if !valid {
            return Err(RepoError::Unauthorized("Invalid credentials".into()));
        }

        let membership = memberships::Entity::find()
            .filter(memberships::Column::UserId.eq(&user.id))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("No active organization membership".into()))?;

        let user_id = Uuid::parse_str(&user.id).map_err(|e| RepoError::Internal(e.to_string()))?;
        let org_id = Uuid::parse_str(&membership.organization_id)
            .map_err(|e| RepoError::Internal(e.to_string()))?;

        self.create_session(
            user_id,
            org_id,
            &membership.role,
            &user.display_name,
            &email,
            None,
        )
        .await
    }

    async fn create_session(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        role: &str,
        display_name: &str,
        email: &str,
        family_id: Option<String>,
    ) -> Result<AuthSessionResult, RepoError> {
        let sid = Uuid::new_v4();
        let raw_refresh = Self::generate_refresh_token();
        let refresh_hash = Self::hash_refresh(&raw_refresh);
        let now = Utc::now();
        let expires_at = (now + Duration::days(30)).to_rfc3339();
        let now_str = now.to_rfc3339();
        let token_family_id = family_id.unwrap_or_else(|| Uuid::new_v4().to_string());

        user_sessions::ActiveModel {
            id: Set(sid.to_string()),
            user_id: Set(user_id.to_string()),
            organization_id: Set(org_id.to_string()),
            refresh_token_hash: Set(refresh_hash),
            token_family_id: Set(Some(token_family_id)),
            device_name: Set(None),
            device_os: Set(None),
            ip_address: Set(None),
            user_agent: Set(None),
            expires_at: Set(expires_at),
            revoked: Set(0),
            revoked_at: Set(None),
            last_used_at: Set(Some(now_str.clone())),
            created_at: Set(now_str.clone()),
        }
        .insert(&self.db)
        .await?;

        audit_logs::ActiveModel {
            id: Set(Uuid::new_v4().to_string()),
            organization_id: Set(org_id.to_string()),
            user_id: Set(user_id.to_string()),
            actor_type: Set("user".to_string()),
            action: Set("auth.session.created".to_string()),
            target_type: Set("session".to_string()),
            target: Set(sid.to_string()),
            metadata_json: Set("{}".to_string()),
            ip_address: Set(None),
            created_at: Set(now_str),
        }
        .insert(&self.db)
        .await?;

        let access_token = self.issue_access_token(user_id, org_id, role, sid)?;
        Ok(AuthSessionResult {
            access_token,
            refresh_token: raw_refresh,
            user_id,
            organization_id: org_id,
            role: role.to_string(),
            display_name: display_name.to_string(),
            email: email.to_string(),
        })
    }

    pub async fn refresh(&self, refresh_token: &str) -> Result<AuthSessionResult, RepoError> {
        let hash = Self::hash_refresh(refresh_token);
        let session = user_sessions::Entity::find()
            .filter(user_sessions::Column::RefreshTokenHash.eq(&hash))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("Invalid refresh token".into()))?;

        if session.revoked != 0 {
            // Reuse detection: revoke all sessions for this user
            user_sessions::Entity::update_many()
                .col_expr(
                    user_sessions::Column::Revoked,
                    sea_orm::sea_query::Expr::value(1),
                )
                .filter(user_sessions::Column::UserId.eq(&session.user_id))
                .exec(&self.db)
                .await?;
            return Err(RepoError::Unauthorized(
                "Refresh token reuse detected".into(),
            ));
        }

        let expires = DateTime::parse_from_rfc3339(&session.expires_at)
            .map_err(|e| RepoError::Internal(e.to_string()))?
            .with_timezone(&Utc);
        if expires < Utc::now() {
            return Err(RepoError::Unauthorized("Refresh token expired".into()));
        }

        // Revoke current token before issuing rotated token
        let family_id = session.token_family_id.clone();
        let user_id_str = session.user_id.clone();
        let org_id_str = session.organization_id.clone();
        let mut active: user_sessions::ActiveModel = session.into();
        active.revoked = Set(1);
        active.revoked_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;

        let user = users::Entity::find_by_id(&user_id_str)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("User not found".into()))?;

        let membership = memberships::Entity::find_by_id((org_id_str.clone(), user_id_str.clone()))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("Membership not found".into()))?;

        let user_id =
            Uuid::parse_str(&user_id_str).map_err(|e| RepoError::Internal(e.to_string()))?;
        let org_id =
            Uuid::parse_str(&org_id_str).map_err(|e| RepoError::Internal(e.to_string()))?;

        self.create_session(
            user_id,
            org_id,
            &membership.role,
            &user.display_name,
            &user.email,
            family_id,
        )
        .await
    }

    pub async fn logout(&self, sid: Uuid) -> Result<(), RepoError> {
        if let Some(session) = user_sessions::Entity::find_by_id(sid.to_string())
            .one(&self.db)
            .await?
        {
            let mut active: user_sessions::ActiveModel = session.into();
            active.revoked = Set(1);
            active.revoked_at = Set(Some(Utc::now().to_rfc3339()));
            active.update(&self.db).await?;
        }
        Ok(())
    }

    pub async fn request_email_code(
        &self,
        email: &str,
    ) -> Result<EmailCodeChallengeResult, RepoError> {
        let (challenge, _) = self.issue_email_code(email).await?;
        Ok(challenge)
    }

    pub async fn issue_email_code(
        &self,
        email: &str,
    ) -> Result<(EmailCodeChallengeResult, String), RepoError> {
        let email = email.trim().to_lowercase();
        if !email.contains('@') || !email.contains('.') {
            return Err(RepoError::Validation("Valid email address required".into()));
        }

        let mut raw = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut raw);
        let code_num = u32::from_be_bytes(raw) % 1_000_000;
        let code = format!("{code_num:06}");
        let code_hash = Self::hash_refresh(&format!("{email}:{code}"));
        let now = Utc::now();
        let expires_at = (now + Duration::minutes(10)).to_rfc3339();

        email_otp_challenges::ActiveModel {
            id: Set(Uuid::new_v4().to_string()),
            email: Set(email.clone()),
            code_hash: Set(code_hash),
            attempts: Set(0),
            consumed: Set(0),
            expires_at: Set(expires_at),
            created_at: Set(now.to_rfc3339()),
        }
        .insert(&self.db)
        .await?;

        tracing::info!(target: "auth_otp", email = %email, "Issued email OTP challenge");

        let has_live_email = [
            "RESEND_API_KEY",
            "POSTMARK_SERVER_TOKEN",
            "EMAIL_WEBHOOK_URL",
        ]
        .iter()
        .any(|k| {
            std::env::var(k)
                .map(|v| !v.trim().is_empty())
                .unwrap_or(false)
        });

        let expose_dev = std::env::var("SAFE_DEV_EXPOSE_OTP")
            .map(|v| v != "0" && v.to_lowercase() != "false")
            .unwrap_or(!has_live_email);

        Ok((
            EmailCodeChallengeResult {
                sent: true,
                expires_in_seconds: 600,
                dev_code: if expose_dev { Some(code.clone()) } else { None },
            },
            code,
        ))
    }

    pub async fn verify_email_code(
        &self,
        email: &str,
        code: &str,
        display_name: Option<&str>,
        organization_name: Option<&str>,
    ) -> Result<AuthSessionResult, RepoError> {
        let email = email.trim().to_lowercase();
        let code = code.trim();
        if !email.contains('@') || code.len() != 6 {
            return Err(RepoError::Validation(
                "Valid email and 6-digit code required".into(),
            ));
        }

        let challenge = email_otp_challenges::Entity::find()
            .filter(email_otp_challenges::Column::Email.eq(&email))
            .filter(email_otp_challenges::Column::Consumed.eq(0))
            .order_by_desc(email_otp_challenges::Column::CreatedAt)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("No active verification code found".into()))?;

        let expires = DateTime::parse_from_rfc3339(&challenge.expires_at)
            .map_err(|e| RepoError::Internal(e.to_string()))?
            .with_timezone(&Utc);
        if expires < Utc::now() {
            return Err(RepoError::Unauthorized("Verification code expired".into()));
        }
        if challenge.attempts >= 5 {
            return Err(RepoError::Unauthorized("Too many invalid attempts".into()));
        }

        let expected_hash = Self::hash_refresh(&format!("{email}:{code}"));
        if challenge.code_hash != expected_hash {
            let next_attempts = challenge.attempts + 1;
            let mut active: email_otp_challenges::ActiveModel = challenge.into();
            active.attempts = Set(next_attempts);
            active.update(&self.db).await?;
            return Err(RepoError::Unauthorized("Invalid verification code".into()));
        }

        let mut active: email_otp_challenges::ActiveModel = challenge.into();
        active.consumed = Set(1);
        active.update(&self.db).await?;

        if let Some(user) = users::Entity::find()
            .filter(users::Column::Email.eq(&email))
            .one(&self.db)
            .await?
        {
            let membership = memberships::Entity::find()
                .filter(memberships::Column::UserId.eq(&user.id))
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    RepoError::Unauthorized("No active organization membership".into())
                })?;

            let user_id =
                Uuid::parse_str(&user.id).map_err(|e| RepoError::Internal(e.to_string()))?;
            let org_id = Uuid::parse_str(&membership.organization_id)
                .map_err(|e| RepoError::Internal(e.to_string()))?;

            return self
                .create_session(
                    user_id,
                    org_id,
                    &membership.role,
                    &user.display_name,
                    &user.email,
                    None,
                )
                .await;
        }

        // First-time OTP user: provision personal organization & owner membership atomically
        let user_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let now = Utc::now().to_rfc3339();
        let fallback_name = email.split('@').next().unwrap_or("User").to_string();
        let clean_name = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_name)
            .to_string();
        let clean_org = organization_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| format!("{clean_name} Workspace"));
        let slug = format!(
            "{}-{}",
            clean_org
                .to_lowercase()
                .replace(|c: char| !c.is_alphanumeric(), "-"),
            &org_id.to_string()[..8]
        );

        let random_pw = Self::generate_refresh_token();
        let password_hash = bcrypt::hash(random_pw, bcrypt::DEFAULT_COST)
            .map_err(|e| RepoError::Internal(e.to_string()))?;

        let txn = self.db.begin().await?;
        organizations::ActiveModel {
            id: Set(org_id.to_string()),
            name: Set(clean_org),
            slug: Set(slug),
            plan_tier: Set("free".to_string()),
            status: Set("active".to_string()),
            settings_json: Set("{}".to_string()),
            max_seats: Set(5),
            max_devices: Set(10),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
            deleted_at: Set(None),
        }
        .insert(&txn)
        .await?;

        users::ActiveModel {
            id: Set(user_id.to_string()),
            email: Set(email.clone()),
            display_name: Set(clean_name.clone()),
            password_hash: Set(password_hash),
            avatar_url: Set(None),
            locale: Set("ar".to_string()),
            mfa_enabled: Set(0),
            mfa_secret_enc: Set(None),
            email_verified_at: Set(Some(now.clone())),
            status: Set("active".to_string()),
            last_login_at: Set(Some(now.clone())),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
            deleted_at: Set(None),
        }
        .insert(&txn)
        .await?;

        memberships::ActiveModel {
            organization_id: Set(org_id.to_string()),
            user_id: Set(user_id.to_string()),
            role: Set("owner".to_string()),
            invited_by: Set(None),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now)),
        }
        .insert(&txn)
        .await?;
        txn.commit().await?;

        self.create_session(user_id, org_id, "owner", &clean_name, &email, None)
            .await
    }

    pub async fn list_user_organizations(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<UserOrganizationSummary>, RepoError> {
        let links = memberships::Entity::find()
            .filter(memberships::Column::UserId.eq(user_id.to_string()))
            .all(&self.db)
            .await?;

        let mut results = Vec::with_capacity(links.len());
        for m in links {
            if let Some(org) = organizations::Entity::find_by_id(&m.organization_id)
                .one(&self.db)
                .await?
            {
                let id =
                    Uuid::parse_str(&org.id).map_err(|e| RepoError::Internal(e.to_string()))?;
                results.push(UserOrganizationSummary {
                    id,
                    name: org.name,
                    slug: org.slug,
                    role: m.role,
                    plan_tier: org.plan_tier,
                });
            }
        }
        Ok(results)
    }

    pub async fn create_organization(
        &self,
        user_id: Uuid,
        name: &str,
    ) -> Result<AuthSessionResult, RepoError> {
        let clean_name = name.trim();
        if clean_name.len() < 2 {
            return Err(RepoError::Validation(
                "Organization name must be at least 2 characters".into(),
            ));
        }

        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("User not found".into()))?;

        let org_id = Uuid::new_v4();
        let now = Utc::now().to_rfc3339();
        let slug = format!(
            "{}-{}",
            clean_name
                .to_lowercase()
                .replace(|c: char| !c.is_alphanumeric(), "-"),
            &org_id.to_string()[..8]
        );

        let txn = self.db.begin().await?;
        organizations::ActiveModel {
            id: Set(org_id.to_string()),
            name: Set(clean_name.to_string()),
            slug: Set(slug),
            plan_tier: Set("free".to_string()),
            status: Set("active".to_string()),
            settings_json: Set("{}".to_string()),
            max_seats: Set(5),
            max_devices: Set(10),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
            deleted_at: Set(None),
        }
        .insert(&txn)
        .await?;

        memberships::ActiveModel {
            organization_id: Set(org_id.to_string()),
            user_id: Set(user_id.to_string()),
            role: Set("owner".to_string()),
            invited_by: Set(Some(user_id.to_string())),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now)),
        }
        .insert(&txn)
        .await?;
        txn.commit().await?;

        self.create_session(
            user_id,
            org_id,
            "owner",
            &user.display_name,
            &user.email,
            None,
        )
        .await
    }

    pub async fn switch_organization(
        &self,
        user_id: Uuid,
        organization_id: Uuid,
    ) -> Result<AuthSessionResult, RepoError> {
        let membership =
            memberships::Entity::find_by_id((organization_id.to_string(), user_id.to_string()))
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    RepoError::Unauthorized("Not a member of this organization".into())
                })?;

        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("User not found".into()))?;

        self.create_session(
            user_id,
            organization_id,
            &membership.role,
            &user.display_name,
            &user.email,
            None,
        )
        .await
    }
}
