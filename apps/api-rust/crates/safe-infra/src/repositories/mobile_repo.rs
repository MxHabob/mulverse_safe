use chrono::{DateTime, Utc};
use ed25519_dalek::{Signer, SigningKey};
use safe_domain::entities::security::SignedRuleBundle;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder,
};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::RepoError;
use crate::entities::{feedback_entries, rule_bundles};

#[derive(Clone)]
pub struct MobileRepository {
    db: DatabaseConnection,
    rule_signing_key: SigningKey,
    rule_key_id: String,
}

impl MobileRepository {
    pub fn new(db: DatabaseConnection, jwt_secret: &str) -> Self {
        let mut seed = [0u8; 32];
        let mut hasher = Sha256::new();
        hasher.update(jwt_secret.as_bytes());
        hasher.update(b"mulverse-safe-ed25519-rules-v1");
        seed.copy_from_slice(&hasher.finalize());

        Self {
            db,
            rule_signing_key: SigningKey::from_bytes(&seed),
            rule_key_id: "c1208ae1-6d8f-49bf-adb0-5c639c47c3a5".to_string(),
        }
    }

    pub async fn ensure_default_rule_bundle(&self) -> Result<(), RepoError> {
        let existing = rule_bundles::Entity::find().one(&self.db).await?;
        if existing.is_some() {
            return Ok(());
        }

        let version = "2026.12.29.1".to_string();
        let rules_json = serde_json::json!({
            "version": version,
            "blocked_domains": ["login-verify-security.example", "paypa1-support.example"],
            "scam_keywords": ["otp", "pin", "urgent transfer"]
        })
        .to_string();
        let sig = self.rule_signing_key.sign(rules_json.as_bytes());
        let signature_ed25519 = hex::encode(sig.to_bytes());
        let checksum_sha256 = hex::encode(Sha256::digest(rules_json.as_bytes()));
        let now_str = Utc::now().to_rfc3339();

        rule_bundles::ActiveModel {
            version: Set(version),
            channel: Set("stable".to_string()),
            rules_json: Set(rules_json),
            signature_ed25519: Set(signature_ed25519),
            public_key_id: Set(self.rule_key_id.clone()),
            rules_count: Set(5),
            checksum_sha256: Set(Some(checksum_sha256)),
            min_app_version: Set(None),
            is_active: Set(1),
            published_at: Set(now_str.clone()),
            created_at: Set(Some(now_str)),
        }
        .insert(&self.db)
        .await?;
        Ok(())
    }

    pub async fn latest_rule_bundle(&self) -> Result<SignedRuleBundle, RepoError> {
        let row = rule_bundles::Entity::find()
            .filter(rule_bundles::Column::IsActive.eq(1))
            .order_by_desc(rule_bundles::Column::PublishedAt)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("No active rule bundle available".into()))?;

        let published_at = DateTime::parse_from_rfc3339(&row.published_at)
            .map_err(|e| RepoError::Internal(e.to_string()))?
            .with_timezone(&Utc);

        Ok(SignedRuleBundle {
            version: row.version,
            signature_ed25519: row.signature_ed25519,
            public_key_id: row.public_key_id,
            published_at,
            rules_count: row.rules_count.max(0) as u32,
        })
    }

    pub async fn record_feedback(
        &self,
        org_id: Uuid,
        target_id: &str,
        verdict: &str,
        notes: Option<&str>,
    ) -> Result<Uuid, RepoError> {
        let id = Uuid::new_v4();
        feedback_entries::ActiveModel {
            id: Set(id.to_string()),
            organization_id: Set(org_id.to_string()),
            user_id: Set(None),
            device_id: Set(None),
            target_id: Set(target_id.to_string()),
            target_kind: Set("unknown".to_string()),
            verdict: Set(verdict.to_string()),
            confidence: Set(None),
            notes: Set(notes.map(ToString::to_string)),
            metadata_json: Set("{}".to_string()),
            reviewed_status: Set("pending".to_string()),
            created_at: Set(Utc::now().to_rfc3339()),
        }
        .insert(&self.db)
        .await?;
        Ok(id)
    }
}
