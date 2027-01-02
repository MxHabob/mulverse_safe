use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use safe_crypto::ms_pqv::{HybridSigner, LocalPolicy};
use safe_crypto::signing_domains::{
    load_or_create_mobile_rules_signer, sign_mobile_rules_bundle, verify_mobile_rules_bundle,
};
use safe_domain::entities::security::SignedRuleBundle;
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, TransactionTrait,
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
        let now = Utc::now();
        let now_unix = now.timestamp().max(0) as u64;
        let verification_blob = self.rule_signer.verification_blob();
        let active_row = rule_bundles::Entity::find()
            .filter(rule_bundles::Column::IsActive.eq(1))
            .order_by_desc(rule_bundles::Column::PublishedAt)
            .order_by_desc(rule_bundles::Column::Version)
            .one(&self.db)
            .await?;

        if let Some(row) = active_row {
            let decoded = hex::decode(row.signature_ed25519.trim()).ok();
            let is_mqg1 = decoded
                .as_ref()
                .is_some_and(|raw| raw.len() > 4 && raw[..4] == *b"MQG1");
            let version_matches = serde_json::from_str::<serde_json::Value>(&row.rules_json)
                .ok()
                .and_then(|v| v.get("version").and_then(|x| x.as_str()).map(str::to_owned))
                .is_none_or(|v| v == row.version);
            let signature_valid = decoded.is_some_and(|signature| {
                verify_mobile_rules_bundle(
                    &verification_blob,
                    &signature,
                    row.rules_json.as_bytes(),
                    now_unix,
                    Some(1),
                    &LocalPolicy::standard(),
                )
                .is_ok()
            });
            if is_mqg1
                && row.public_key_id.eq_ignore_ascii_case(&self.rule_key_id)
                && version_matches
                && signature_valid
            {
                return Ok(());
            }
        }

        // No currently valid MQG1 bundle (fresh DB, legacy Ed25519 row, rotated key,
        // or expired time bounds): deactivate old rows and publish a fresh bundle.
        let txn = self.db.begin().await?;
        let base_version = now.format("%Y.%m.%d").to_string();
        let mut revision = 1u32;
        let version = loop {
            let candidate = format!("{base_version}.{revision}");
            if rule_bundles::Entity::find_by_id(candidate.clone())
                .one(&txn)
                .await?
                .is_none()
            {
                break candidate;
            }
            revision = revision.saturating_add(1);
        };
        let existing_rows = rule_bundles::Entity::find().all(&txn).await?;
        let mut max_counter = existing_rows.len() as u64;
        for row in &existing_rows {
            if let Ok(sig) = hex::decode(row.signature_ed25519.trim()) {
                if let Ok(meta) = verify_mobile_rules_bundle(
                    &verification_blob,
                    &sig,
                    row.rules_json.as_bytes(),
                    now_unix,
                    None,
                    &LocalPolicy::standard(),
                ) {
                    if let Some(c) = meta.counter {
                        max_counter = max_counter.max(c);
                    }
                }
            }
        }
        let next_counter = max_counter.saturating_add(1).max(1);

        let blocked_domains = [
            "login-verify-security.example",
            "paypa1-support.example",
            "secure-bank-alert.com",
            "login-verify-update.com",
            "anydesk-support-help.com",
        ];
        let scam_keywords = [
            "urgent transfer",
            "anydesk",
            "teamviewer",
            "تحويل فوري",
            "مشاركة الشاشة",
            "ارسل رمز التحقق",
        ];
        let rules_count = (blocked_domains.len() + scam_keywords.len()) as i32;
        let rules_json = serde_json::json!({
            "version": version,
            "blocked_domains": blocked_domains,
            "scam_keywords": scam_keywords
        })
        .to_string();

        let mqg1_sig = sign_mobile_rules_bundle(
            &self.rule_signer,
            rules_json.as_bytes(),
            next_counter,
            Some(now_unix),
            Some(now_unix.saturating_add(30 * 86_400)),
        )
        .map_err(|e| RepoError::Internal(e.to_string()))?;
        let signature_hex = hex::encode(&mqg1_sig);
        let checksum_sha256 = hex::encode(Sha256::digest(rules_json.as_bytes()));
        let now_str = now.to_rfc3339();

        let existing_active = rule_bundles::Entity::find()
            .filter(rule_bundles::Column::IsActive.eq(1))
            .all(&txn)
            .await?;
        for row in existing_active {
            let mut active: rule_bundles::ActiveModel = row.into();
            active.is_active = Set(0);
            active.update(&txn).await?;
        }

        rule_bundles::ActiveModel {
            version: Set(version),
            channel: Set("stable".to_string()),
            rules_json: Set(rules_json),
            signature_ed25519: Set(signature_hex),
            public_key_id: Set(self.rule_key_id.clone()),
            rules_count: Set(rules_count),
            checksum_sha256: Set(Some(checksum_sha256)),
            min_app_version: Set(None),
            is_active: Set(1),
            published_at: Set(now_str.clone()),
            created_at: Set(Some(now_str)),
        }
        .insert(&txn)
        .await?;
        txn.commit().await?;
        Ok(())
    }

    pub async fn latest_rule_bundle(&self) -> Result<SignedRuleBundle, RepoError> {
        // Refresh expired/legacy seed rows so clients enforcing MQG1 time bounds
        // never receive an unusable bundle after 30-day expiry or DB migration.
        self.ensure_default_rule_bundle().await?;
        let row = rule_bundles::Entity::find()
            .filter(rule_bundles::Column::IsActive.eq(1))
            .order_by_desc(rule_bundles::Column::PublishedAt)
            .order_by_desc(rule_bundles::Column::Version)
            .one(&self.db)
            .await?
            .ok_or_else(|| RepoError::NotFound("No active rule bundle available".into()))?;

        let published_at = DateTime::parse_from_rfc3339(&row.published_at)
            .map_err(|e| RepoError::Internal(e.to_string()))?
            .with_timezone(&Utc);

        let decoded_sig = hex::decode(row.signature_ed25519.trim()).ok();
        let is_mqg1 = decoded_sig
            .as_deref()
            .is_some_and(|raw| raw.len() > 4 && raw[..4] == *b"MQG1");
        if decoded_sig.is_some() && !is_mqg1 && row.signature_ed25519.len() >= 8 {
            // Legacy Ed25519 bundle rows remain readable, but never mislabeled as MQG1.
            tracing::debug!(
                bundle_version = %row.version,
                "active rule bundle uses legacy non-MQG1 signature"
            );
        }

        Ok(SignedRuleBundle {
            version: row.version,
            rules_json: row.rules_json,
            signature_mqg1: if is_mqg1 {
                Some(row.signature_ed25519.trim().to_lowercase())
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
