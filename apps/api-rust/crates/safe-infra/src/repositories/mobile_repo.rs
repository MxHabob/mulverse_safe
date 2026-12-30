use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use safe_crypto::ms_pqv::HybridSigner;
use safe_crypto::signing_domains::{load_or_create_mobile_rules_signer, sign_mobile_rules_bundle};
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
    rule_signer: Arc<HybridSigner>,
    rule_key_id: String,
}

impl MobileRepository {
    /// Initialize `MobileRepository` with a dedicated `MS-PQV v1` (`MQS1`) hybrid
    /// signing key (`Ed25519 + ML-DSA-65`) — NEVER derived from `JWT_SECRET` and
    /// cryptographically domain-separated from license verification keys.
    pub fn new(db: DatabaseConnection, data_dir: Option<&Path>) -> Self {
        let signer = load_or_create_mobile_rules_signer(data_dir)
            .expect("failed to load or generate dedicated mobile rules MQS1 key");
        let rule_key_id = hex::encode(signer.key_id());
        Self {
            db,
            rule_signer: Arc::new(signer),
            rule_key_id,
        }
    }

    /// Canonical hex-encoded `MQV1` hybrid verification key for mobile clients to pin.
    #[must_use]
    pub fn verification_key_mqv1_hex(&self) -> String {
        hex::encode(self.rule_signer.verification_blob())
    }

    pub async fn ensure_default_rule_bundle(&self) -> Result<(), RepoError> {
        let existing = rule_bundles::Entity::find().one(&self.db).await?;
        if existing.is_some() {
            return Ok(());
        }

        let version = "2026.12.31.1".to_string();
        let rules_json = serde_json::json!({
            "version": version,
            "blocked_domains": ["login-verify-security.example", "paypa1-support.example"],
            "scam_keywords": ["otp", "pin", "urgent transfer"]
        })
        .to_string();

        let now = Utc::now();
        let now_unix = now.timestamp().max(0) as u64;
        let mqg1_sig = sign_mobile_rules_bundle(
            &self.rule_signer,
            rules_json.as_bytes(),
            1,
            Some(now_unix),
            Some(now_unix.saturating_add(30 * 86_400)),
        )
        .map_err(|e| RepoError::Internal(e.to_string()))?;

        let signature_hex = hex::encode(&mqg1_sig);
        let checksum_sha256 = hex::encode(Sha256::digest(rules_json.as_bytes()));
        let now_str = now.to_rfc3339();

        rule_bundles::ActiveModel {
            version: Set(version),
            channel: Set("stable".to_string()),
            rules_json: Set(rules_json),
            signature_ed25519: Set(signature_hex),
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

        let is_mqg1 = row.signature_ed25519.starts_with("4d514731")
            || row.signature_ed25519.starts_with("4D514731");

        Ok(SignedRuleBundle {
            version: row.version,
            signature_mqg1: if is_mqg1 {
                Some(row.signature_ed25519.clone())
            } else {
                None
            },
            verification_key_mqv1: Some(self.verification_key_mqv1_hex()),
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
