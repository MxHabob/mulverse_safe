use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{
    Algorithm as JwtAlgorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode,
};
use rand::RngCore;
use safe_crypto::ms_pqv::kdf;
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

const ARGON2_MEMORY_KIB: u32 = 19_456;
const ARGON2_TIME_COST: u32 = 2;
const ARGON2_PARALLELISM: u32 = 1;

impl AuthRepository {
    pub(crate) fn hash_password(password: &str) -> Result<String, RepoError> {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let params = Params::new(
            ARGON2_MEMORY_KIB,
            ARGON2_TIME_COST,
            ARGON2_PARALLELISM,
            Some(32),
        )
        .map_err(|e| RepoError::Internal(e.to_string()))?;
        let mut out = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), &salt, &mut out)
            .map_err(|e| RepoError::Internal(e.to_string()))?;
        let salt_b64 = STANDARD_NO_PAD.encode(salt);
        let hash_b64 = STANDARD_NO_PAD.encode(out);
        Ok(format!(
            "$argon2id$v=19$m={ARGON2_MEMORY_KIB},t={ARGON2_TIME_COST},p={ARGON2_PARALLELISM}${salt_b64}${hash_b64}"
        ))
    }

    pub(crate) fn verify_password(password: &str, stored: &str) -> Result<bool, RepoError> {
        if stored.starts_with("$argon2id$") {
            let parts: Vec<&str> = stored.split('$').collect();
            if parts.len() != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
                return Ok(false);
            }
            let mut m: Option<u32> = None;
            let mut t: Option<u32> = None;
            let mut p: Option<u32> = None;
            for kv in parts[3].split(',') {
                if let Some(val) = kv.strip_prefix("m=") {
                    m = val.parse().ok();
                } else if let Some(val) = kv.strip_prefix("t=") {
                    t = val.parse().ok();
                } else if let Some(val) = kv.strip_prefix("p=") {
                    p = val.parse().ok();
                }
            }
            let (Some(m), Some(t), Some(p)) = (m, t, p) else {
                return Ok(false);
            };
            if !(8..=262_144).contains(&m) || !(1..=10).contains(&t) || !(1..=8).contains(&p) {
                return Ok(false);
            }
            let Ok(salt) = STANDARD_NO_PAD.decode(parts[4]) else {
                return Ok(false);
            };
            let Ok(expected) = STANDARD_NO_PAD.decode(parts[5]) else {
                return Ok(false);
            };
            if salt.len() < 8 || expected.len() != 32 {
                return Ok(false);
            }
            let Ok(params) = Params::new(m, t, p, Some(32)) else {
                return Ok(false);
            };
            let mut actual = [0u8; 32];
            if Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
                .hash_password_into(password.as_bytes(), &salt, &mut actual)
                .is_err()
            {
                return Ok(false);
            }
            return Ok(kdf::ct_eq(&actual, &expected));
        }

        if stored.starts_with("$2") {
            return bcrypt::verify(password, stored)
                .map_err(|e| RepoError::Internal(e.to_string()));
        }

        Ok(false)
    }

    fn hash_otp_salted(email: &str, code: &str) -> String {
        let mut salt = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut salt);
        let digest = kdf::sha256_parts(&[
            b"mulverse-safe|otp|v2|",
            &salt,
            b"|",
            email.as_bytes(),
            b":",
            code.as_bytes(),
        ]);
        format!("v2:{}:{}", hex::encode(salt), hex::encode(digest))
    }

    fn verify_otp_hash(email: &str, code: &str, stored: &str) -> bool {
        if let Some(rest) = stored.strip_prefix("v2:") {
            let Some((salt_hex, digest_hex)) = rest.split_once(':') else {
                return false;
            };
            let (Ok(salt), Ok(expected)) = (hex::decode(salt_hex), hex::decode(digest_hex)) else {
                return false;
            };
            if salt.len() != 16 || expected.len() != 32 {
                return false;
            }
            let actual = kdf::sha256_parts(&[
                b"mulverse-safe|otp|v2|",
                &salt,
                b"|",
                email.as_bytes(),
                b":",
                code.as_bytes(),
            ]);
            return kdf::ct_eq(&actual, &expected);
        }

        let legacy = Self::hash_refresh(&format!("{email}:{code}"));
        kdf::ct_eq(legacy.as_bytes(), stored.as_bytes())
    }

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
            &Header::new(JwtAlgorithm::HS256),
            &claims,
            &EncodingKey::from_secret(&self.jwt_secret),
        )
        .map_err(|e| RepoError::Internal(e.to_string()))
    }

    pub fn verify_access_token(&self, token: &str) -> Result<AccessClaims, RepoError> {
        let data = decode::<AccessClaims>(
            token,
            &DecodingKey::from_secret(&self.jwt_secret),
            &Validation::new(JwtAlgorithm::HS256),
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

        let password_hash = Self::hash_password(password)?;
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
        self.login_with_2fa(email, password, None).await
    }

    pub async fn login_with_2fa(
        &self,
        email: &str,
        password: &str,
        totp_code: Option<&str>,
    ) -> Result<AuthSessionResult, RepoError> {
        let email = email.trim().to_lowercase();
        let user = users::Entity::find()
            .filter(users::Column::Email.eq(&email))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("Invalid credentials".into()))?;

        let valid = Self::verify_password(password, &user.password_hash)?;
        if !valid {
            return Err(RepoError::Unauthorized("Invalid credentials".into()));
        }

        if user.password_hash.starts_with("$2") {
            let upgraded = Self::hash_password(password)?;
            let mut active: users::ActiveModel = user.clone().into();
            active.password_hash = Set(upgraded);
            active.updated_at = Set(Some(Utc::now().to_rfc3339()));
            let _ = active.update(&self.db).await;
        }

        if user.mfa_enabled != 0 {
            let secret_b32 = user
                .mfa_secret_enc
                .as_deref()
                .ok_or_else(|| RepoError::Internal("MFA secret missing".into()))?;
            let code = totp_code
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| RepoError::Unauthorized("mfa_required".into()))?;
            if !Self::verify_totp(secret_b32, code) {
                return Err(RepoError::Unauthorized("Invalid 2FA code".into()));
            }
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
        let code_hash = Self::hash_otp_salted(&email, &code);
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

        let expose_dev = std::env::var("SAFE_DEV_EXPOSE_OTP")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
            .unwrap_or(false);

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
        self.verify_email_code_with_2fa(email, code, display_name, organization_name, None)
            .await
    }

    pub async fn verify_email_code_with_2fa(
        &self,
        email: &str,
        code: &str,
        display_name: Option<&str>,
        organization_name: Option<&str>,
        totp_code: Option<&str>,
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

        if !Self::verify_otp_hash(&email, code, &challenge.code_hash) {
            let next_attempts = challenge.attempts + 1;
            let mut active: email_otp_challenges::ActiveModel = challenge.into();
            active.attempts = Set(next_attempts);
            active.update(&self.db).await?;
            return Err(RepoError::Unauthorized("Invalid verification code".into()));
        }

        let existing_user = users::Entity::find()
            .filter(users::Column::Email.eq(&email))
            .one(&self.db)
            .await?;

        if let Some(ref user) = existing_user
            && user.mfa_enabled != 0
        {
            let secret_b32 = user
                .mfa_secret_enc
                .as_deref()
                .ok_or_else(|| RepoError::Internal("MFA secret missing".into()))?;
            let mfa_code = totp_code
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .ok_or_else(|| RepoError::Unauthorized("mfa_required".into()))?;
            if !Self::verify_totp(secret_b32, mfa_code) {
                return Err(RepoError::Unauthorized("Invalid 2FA code".into()));
            }
        }

        let mut active: email_otp_challenges::ActiveModel = challenge.into();
        active.consumed = Set(1);
        active.update(&self.db).await?;

        if let Some(user) = existing_user {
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
        let password_hash = Self::hash_password(&random_pw)?;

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

    pub async fn get_2fa_status(&self, user_id: Uuid) -> Result<bool, RepoError> {
        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("User not found".into()))?;
        Ok(user.mfa_enabled != 0)
    }

    pub async fn setup_2fa(&self, user_id: Uuid) -> Result<(String, String), RepoError> {
        use rand::RngCore;
        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("User not found".into()))?;

        let mut raw = [0u8; 20];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let secret = Self::base32_encode(&raw);
        let label = format!("Mulverse%20Safe:{}", user.email);
        let otpauth_url = format!(
            "otpauth://totp/{label}?secret={secret}&issuer=Mulverse%20Safe&digits=6&period=30"
        );

        let mut active: users::ActiveModel = user.into();
        active.mfa_secret_enc = Set(Some(secret.clone()));
        active.updated_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;

        Ok((secret, otpauth_url))
    }

    pub async fn enable_2fa(&self, user_id: Uuid, code: &str) -> Result<(), RepoError> {
        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("User not found".into()))?;
        let secret = user
            .mfa_secret_enc
            .as_deref()
            .ok_or_else(|| RepoError::Validation("2FA setup must be initiated first".into()))?;
        if !Self::verify_totp(secret, code.trim()) {
            return Err(RepoError::Unauthorized(
                "Invalid 2FA verification code".into(),
            ));
        }
        let mut active: users::ActiveModel = user.into();
        active.mfa_enabled = Set(1);
        active.updated_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;
        Ok(())
    }

    pub async fn disable_2fa(&self, user_id: Uuid, code: &str) -> Result<(), RepoError> {
        let user = users::Entity::find_by_id(user_id.to_string())
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("User not found".into()))?;
        if user.mfa_enabled != 0 {
            let secret = user
                .mfa_secret_enc
                .as_deref()
                .ok_or_else(|| RepoError::Internal("MFA secret missing".into()))?;
            if !Self::verify_totp(secret, code.trim()) {
                return Err(RepoError::Unauthorized(
                    "Invalid 2FA verification code".into(),
                ));
            }
        }
        let mut active: users::ActiveModel = user.into();
        active.mfa_enabled = Set(0);
        active.mfa_secret_enc = Set(None);
        active.updated_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;
        Ok(())
    }

    pub async fn list_sessions(
        &self,
        user_id: Uuid,
        current_sid: Uuid,
    ) -> Result<Vec<UserSessionSummary>, RepoError> {
        let rows = user_sessions::Entity::find()
            .filter(user_sessions::Column::UserId.eq(user_id.to_string()))
            .filter(user_sessions::Column::Revoked.eq(0))
            .all(&self.db)
            .await?;
        let now = Utc::now();
        let current_str = current_sid.to_string();
        let mut out = Vec::new();
        for row in rows {
            if let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&row.expires_at)
                && exp.with_timezone(&Utc) <= now
            {
                continue;
            }
            out.push(UserSessionSummary {
                id: row.id.clone(),
                organization_id: row.organization_id,
                device_name: row.device_name,
                created_at: row.created_at,
                expires_at: row.expires_at,
                is_current: row.id == current_str,
            });
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        Ok(out)
    }

    pub async fn revoke_session(&self, user_id: Uuid, target_sid: Uuid) -> Result<(), RepoError> {
        let Some(row) = user_sessions::Entity::find_by_id(target_sid.to_string())
            .one(&self.db)
            .await?
        else {
            return Err(RepoError::NotFound("Session not found".into()));
        };
        if row.user_id != user_id.to_string() {
            return Err(RepoError::Unauthorized(
                "Cannot revoke another user's session".into(),
            ));
        }
        let mut active: user_sessions::ActiveModel = row.into();
        active.revoked = Set(1);
        active.revoked_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;
        Ok(())
    }

    pub async fn revoke_other_sessions(
        &self,
        user_id: Uuid,
        current_sid: Uuid,
    ) -> Result<u64, RepoError> {
        let rows = user_sessions::Entity::find()
            .filter(user_sessions::Column::UserId.eq(user_id.to_string()))
            .filter(user_sessions::Column::Revoked.eq(0))
            .filter(user_sessions::Column::Id.ne(current_sid.to_string()))
            .all(&self.db)
            .await?;
        let count = rows.len() as u64;
        let now_str = Utc::now().to_rfc3339();
        for row in rows {
            let mut active: user_sessions::ActiveModel = row.into();
            active.revoked = Set(1);
            active.revoked_at = Set(Some(now_str.clone()));
            active.update(&self.db).await?;
        }
        Ok(count)
    }

    fn base32_encode(data: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut bits = 0u32;
        let mut val = 0u32;
        for &b in data {
            val = (val << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((val >> bits) & 0x1f) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((val << (5 - bits)) & 0x1f) as usize] as char);
        }
        out
    }

    fn base32_decode(s: &str) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut bits = 0u32;
        let mut val = 0u32;
        for ch in s.bytes() {
            if ch == b'=' || ch.is_ascii_whitespace() {
                continue;
            }
            let v = match ch.to_ascii_uppercase() {
                b'A'..=b'Z' => u32::from(ch.to_ascii_uppercase() - b'A'),
                b'2'..=b'7' => u32::from(ch - b'2' + 26),
                _ => return None,
            };
            val = (val << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(((val >> bits) & 0xff) as u8);
            }
        }
        Some(out)
    }

    fn totp_at(secret: &[u8], step: u64) -> Option<u32> {
        use hmac::{Hmac, Mac};
        use sha1::Sha1;
        let mut mac = Hmac::<Sha1>::new_from_slice(secret).ok()?;
        mac.update(&step.to_be_bytes());
        let hash = mac.finalize().into_bytes();
        let offset = (hash[19] & 0x0f) as usize;
        let bin = ((u32::from(hash[offset]) & 0x7f) << 24)
            | (u32::from(hash[offset + 1]) << 16)
            | (u32::from(hash[offset + 2]) << 8)
            | u32::from(hash[offset + 3]);
        Some(bin % 1_000_000)
    }

    fn verify_totp(secret_b32: &str, code: &str) -> bool {
        if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        let Ok(parsed) = code.parse::<u32>() else {
            return false;
        };
        let Some(secret) = Self::base32_decode(secret_b32) else {
            return false;
        };
        let now_step = (Utc::now().timestamp().max(0) as u64) / 30;
        for delta in [-1i64, 0, 1] {
            let step = (now_step as i64 + delta).max(0) as u64;
            if Self::totp_at(&secret, step) == Some(parsed) {
                return true;
            }
        }
        false
    }

    pub async fn list_organization_members(
        &self,
        org_id: Uuid,
        requester_id: Uuid,
    ) -> Result<Vec<OrganizationMemberSummary>, RepoError> {
        let org_str = org_id.to_string();
        let req_str = requester_id.to_string();
        memberships::Entity::find_by_id((org_str.clone(), req_str))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::Unauthorized("Not a member of this organization".into()))?;

        let rows = memberships::Entity::find()
            .filter(memberships::Column::OrganizationId.eq(&org_str))
            .all(&self.db)
            .await?;

        let mut out = Vec::with_capacity(rows.len());
        for m in rows {
            if let Some(u) = users::Entity::find_by_id(&m.user_id).one(&self.db).await? {
                out.push(OrganizationMemberSummary {
                    user_id: u.id,
                    email: u.email,
                    display_name: u.display_name,
                    role: m.role,
                    created_at: m.created_at,
                });
            }
        }
        out.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        Ok(out)
    }

    fn normalize_member_role(role: &str) -> Result<&'static str, RepoError> {
        match role.trim().to_lowercase().as_str() {
            "admin" => Ok("admin"),
            "analyst" => Ok("analyst"),
            "responder" => Ok("responder"),
            "viewer" => Ok("viewer"),
            _ => Err(RepoError::Validation(
                "Role must be admin, analyst, responder, or viewer".into(),
            )),
        }
    }

    async fn require_org_manager(&self, org_id: &str, requester_id: &str) -> Result<(), RepoError> {
        let membership =
            memberships::Entity::find_by_id((org_id.to_string(), requester_id.to_string()))
                .one(&self.db)
                .await?
                .ok_or_else(|| {
                    RepoError::Unauthorized("Not a member of this organization".into())
                })?;
        if membership.role != "owner" && membership.role != "admin" {
            return Err(RepoError::Unauthorized(
                "Owner or admin role required".into(),
            ));
        }
        Ok(())
    }

    pub async fn add_organization_member(
        &self,
        org_id: Uuid,
        requester_id: Uuid,
        email: &str,
        role: &str,
    ) -> Result<OrganizationMemberSummary, RepoError> {
        let org_str = org_id.to_string();
        let req_str = requester_id.to_string();
        self.require_org_manager(&org_str, &req_str).await?;
        let clean_role = Self::normalize_member_role(role)?;
        let clean_email = email.trim().to_lowercase();
        if !clean_email.contains('@') || clean_email.len() < 5 {
            return Err(RepoError::Validation("Valid email address required".into()));
        }

        let now = Utc::now().to_rfc3339();
        let user = if let Some(existing) = users::Entity::find()
            .filter(users::Column::Email.eq(&clean_email))
            .one(&self.db)
            .await?
        {
            existing
        } else {
            let new_uid = Uuid::new_v4().to_string();
            let fallback_name = clean_email
                .split('@')
                .next()
                .unwrap_or("Member")
                .to_string();
            let random_pw = Self::generate_refresh_token();
            let pw_hash = Self::hash_password(&random_pw)?;
            users::ActiveModel {
                id: Set(new_uid.clone()),
                email: Set(clean_email.clone()),
                password_hash: Set(pw_hash),
                display_name: Set(fallback_name),
                avatar_url: Set(None),
                locale: Set("ar".to_string()),
                mfa_enabled: Set(0),
                mfa_secret_enc: Set(None),
                email_verified_at: Set(None),
                status: Set("active".to_string()),
                last_login_at: Set(None),
                created_at: Set(now.clone()),
                updated_at: Set(Some(now.clone())),
                deleted_at: Set(None),
            }
            .insert(&self.db)
            .await?
        };

        if memberships::Entity::find_by_id((org_str.clone(), user.id.clone()))
            .one(&self.db)
            .await?
            .is_some()
        {
            return Err(RepoError::Conflict(
                "User is already a member of this organization".into(),
            ));
        }

        memberships::ActiveModel {
            organization_id: Set(org_str),
            user_id: Set(user.id.clone()),
            role: Set(clean_role.to_string()),
            invited_by: Set(Some(req_str)),
            created_at: Set(now.clone()),
            updated_at: Set(Some(now.clone())),
        }
        .insert(&self.db)
        .await?;

        Ok(OrganizationMemberSummary {
            user_id: user.id,
            email: user.email,
            display_name: user.display_name,
            role: clean_role.to_string(),
            created_at: now,
        })
    }

    pub async fn update_organization_member_role(
        &self,
        org_id: Uuid,
        requester_id: Uuid,
        target_user_id: Uuid,
        role: &str,
    ) -> Result<(), RepoError> {
        let org_str = org_id.to_string();
        let req_str = requester_id.to_string();
        self.require_org_manager(&org_str, &req_str).await?;
        let clean_role = Self::normalize_member_role(role)?;

        let membership = memberships::Entity::find_by_id((org_str, target_user_id.to_string()))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Member not found".into()))?;
        if membership.role == "owner" {
            return Err(RepoError::Validation(
                "Cannot change the organization owner's role".into(),
            ));
        }
        let mut active: memberships::ActiveModel = membership.into();
        active.role = Set(clean_role.to_string());
        active.updated_at = Set(Some(Utc::now().to_rfc3339()));
        active.update(&self.db).await?;
        Ok(())
    }

    pub async fn remove_organization_member(
        &self,
        org_id: Uuid,
        requester_id: Uuid,
        target_user_id: Uuid,
    ) -> Result<(), RepoError> {
        let org_str = org_id.to_string();
        let req_str = requester_id.to_string();
        self.require_org_manager(&org_str, &req_str).await?;
        let membership = memberships::Entity::find_by_id((org_str, target_user_id.to_string()))
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("Member not found".into()))?;
        if membership.role == "owner" {
            return Err(RepoError::Validation(
                "Cannot remove the organization owner".into(),
            ));
        }
        let active: memberships::ActiveModel = membership.into();
        active.delete(&self.db).await?;
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct OrganizationMemberSummary {
    pub user_id: String,
    pub email: String,
    pub display_name: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone)]
pub struct UserSessionSummary {
    pub id: String,
    pub organization_id: String,
    pub device_name: Option<String>,
    pub created_at: String,
    pub expires_at: String,
    pub is_current: bool,
}
