use chrono::{DateTime, Utc};
use safe_crypto::ms_pqv::LocalPolicy;
use safe_crypto::vault_head::{SignedVaultHead, VaultStateHead};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RepoError;
use crate::entities::{vault_heads, vault_items};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemRecord {
    pub id: String,
    pub kind: String,
    pub ciphertext: String,
    pub nonce: String,
    pub version: i64,
    pub deleted: bool,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct VaultSyncResult {
    pub server_epoch: u64,
    pub signed_vault_head: Option<SignedVaultHead>,
    pub identity_mqv1_hex: Option<String>,
    pub items: Vec<VaultItemRecord>,
}

#[derive(Clone)]
pub struct VaultRepository {
    db: DatabaseConnection,
}

impl VaultRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn sync_vault(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        incoming: Vec<VaultItemRecord>,
    ) -> Result<Vec<VaultItemRecord>, RepoError> {
        let res = self
            .sync_vault_with_head(user_id, org_id, None, None, None, incoming)
            .await?;
        Ok(res.items)
    }

    /// Zero-knowledge encrypted vault sync with monotonic epoch & multi-device
    /// conflict detection (`RepoError::Conflict` -> HTTP `409 Conflict`).
    pub async fn sync_vault_checked(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        expected_epoch: Option<u64>,
        incoming: Vec<VaultItemRecord>,
    ) -> Result<VaultSyncResult, RepoError> {
        self.sync_vault_with_head(user_id, org_id, expected_epoch, None, None, incoming)
            .await
    }

    /// Full MS-PQV v1 zero-knowledge vault sync with persisted, `MQG1`-verified
    /// [`SignedVaultHead`], pinned `identity_mqv1_hex`, and monotonic epoch checks.
    pub async fn sync_vault_with_head(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        expected_epoch: Option<u64>,
        signed_vault_head: Option<SignedVaultHead>,
        identity_mqv1_hex: Option<String>,
        incoming: Vec<VaultItemRecord>,
    ) -> Result<VaultSyncResult, RepoError> {
        let user_id_str = user_id.to_string();
        let org_id_str = org_id.to_string();
        let txn = self.db.begin().await?;

        let current_rows = vault_items::Entity::find()
            .filter(vault_items::Column::UserId.eq(&user_id_str))
            .all(&txn)
            .await?;
        let existing_head = vault_heads::Entity::find_by_id(&user_id_str)
            .one(&txn)
            .await?;

        let items_max_epoch: u64 = current_rows
            .iter()
            .map(|r| r.version.max(0) as u64)
            .max()
            .unwrap_or(0);
        let head_epoch: u64 = existing_head
            .as_ref()
            .map(|h| h.vault_epoch.max(0) as u64)
            .unwrap_or(0);
        let current_epoch = items_max_epoch.max(head_epoch);

        if expected_epoch.is_some() || signed_vault_head.is_some() {
            let next_head_epoch = signed_vault_head.as_ref().map(|h| h.head.vault_epoch);
            safe_crypto::vault_head::check_server_epoch_advance(
                current_epoch,
                expected_epoch,
                next_head_epoch,
            )
            .map_err(|e| RepoError::Conflict(e.to_string()))?;
        }

        if let Some(ref signed) = signed_vault_head {
            if signed.head.user_id != user_id || signed.head.org_id != org_id {
                return Err(RepoError::Validation(
                    "signed_vault_head user_id/org_id does not match authenticated caller"
                        .to_string(),
                ));
            }
            if signed.head.key_version == 0 {
                return Err(RepoError::Validation(
                    "signed_vault_head key_version must be >= 1".to_string(),
                ));
            }

            // Pin identity_mqv1_hex on first head write; forbid silent key swaps later.
            let pinned_identity_hex = match (
                existing_head
                    .as_ref()
                    .and_then(|h| h.identity_mqv1_hex.clone()),
                identity_mqv1_hex.as_ref(),
            ) {
                (Some(existing_id), Some(supplied_id)) => {
                    if !existing_id.eq_ignore_ascii_case(supplied_id.trim()) {
                        return Err(RepoError::Conflict(
                            "vault identity_mqv1_hex mismatch against pinned vault identity"
                                .to_string(),
                        ));
                    }
                    Some(existing_id)
                }
                (Some(existing_id), None) => Some(existing_id),
                (None, Some(supplied_id)) => Some(supplied_id.trim().to_lowercase()),
                (None, None) => None,
            };

            // Verify mandatory hybrid MQG1 signature whenever the vault identity key is pinned/supplied.
            if let Some(ref mqv1_hex) = pinned_identity_hex {
                let mqv1_bytes = hex::decode(mqv1_hex).map_err(|_| {
                    RepoError::Validation("invalid hex in identity_mqv1_hex".to_string())
                })?;
                let anchor = existing_head.as_ref().map(|h| h.vault_epoch.max(0) as u64);
                safe_crypto::vault_head::verify_vault_head(
                    &mqv1_bytes,
                    signed,
                    anchor,
                    None,
                    &LocalPolicy::mulverse_vault(),
                )
                .map_err(|e| {
                    RepoError::Validation(format!("signed_vault_head verification failed: {e}"))
                })?;
            } else {
                // Even without a server-side pinned MQV1 key, ensure valid MQG1 wire framing.
                let sig_bytes = hex::decode(&signed.mqg1_signature_hex).map_err(|_| {
                    RepoError::Validation("invalid hex in mqg1_signature_hex".to_string())
                })?;
                if sig_bytes.len() < 4 || &sig_bytes[0..4] != b"MQG1" {
                    return Err(RepoError::Validation(
                        "signed_vault_head signature must carry MQG1 magic".to_string(),
                    ));
                }
            }

            let head_json = serde_json::to_string(&signed.head)
                .map_err(|e| RepoError::Internal(e.to_string()))?;
            let merkle_root_hex = hex::encode(signed.head.merkle_root);
            let now_str = Utc::now().to_rfc3339();

            match existing_head {
                Some(model) => {
                    let mut active: vault_heads::ActiveModel = model.into();
                    active.organization_id = Set(org_id_str.clone());
                    active.vault_id = Set(signed.head.vault_id.to_string());
                    active.vault_epoch = Set(signed.head.vault_epoch as i64);
                    active.key_version = Set(signed.head.key_version as i32);
                    active.item_count = Set(signed.head.item_count as i64);
                    active.merkle_root_hex = Set(merkle_root_hex);
                    active.head_json = Set(head_json);
                    active.mqg1_signature_hex = Set(signed.mqg1_signature_hex.clone());
                    active.identity_mqv1_hex = Set(pinned_identity_hex);
                    active.updated_at = Set(now_str);
                    active.update(&txn).await?;
                }
                None => {
                    vault_heads::ActiveModel {
                        user_id: Set(user_id_str.clone()),
                        organization_id: Set(org_id_str.clone()),
                        vault_id: Set(signed.head.vault_id.to_string()),
                        vault_epoch: Set(signed.head.vault_epoch as i64),
                        key_version: Set(signed.head.key_version as i32),
                        item_count: Set(signed.head.item_count as i64),
                        merkle_root_hex: Set(merkle_root_hex),
                        head_json: Set(head_json),
                        mqg1_signature_hex: Set(signed.mqg1_signature_hex.clone()),
                        identity_mqv1_hex: Set(pinned_identity_hex),
                        updated_at: Set(now_str),
                    }
                    .insert(&txn)
                    .await?;
                }
            }
        }

        for item in incoming {
            let existing = vault_items::Entity::find_by_id((item.id.clone(), user_id_str.clone()))
                .one(&txn)
                .await?;

            match existing {
                Some(model) => {
                    if item.version < model.version {
                        return Err(RepoError::Conflict(format!(
                            "vault item {} version rollback/conflict: incoming {} < server {}",
                            item.id, item.version, model.version
                        )));
                    }
                    if item.version >= model.version {
                        let mut active: vault_items::ActiveModel = model.into();
                        active.kind = Set(item.kind);
                        active.ciphertext = Set(item.ciphertext);
                        active.nonce = Set(item.nonce);
                        active.version = Set(item.version);
                        active.deleted = Set(if item.deleted { 1 } else { 0 });
                        active.updated_at = Set(item.updated_at.to_rfc3339());
                        active.update(&txn).await?;
                    }
                }
                None => {
                    let now_str = item.updated_at.to_rfc3339();
                    vault_items::ActiveModel {
                        id: Set(item.id),
                        user_id: Set(user_id_str.clone()),
                        organization_id: Set(org_id_str.clone()),
                        kind: Set(item.kind),
                        ciphertext: Set(item.ciphertext),
                        nonce: Set(item.nonce),
                        key_version: Set(1),
                        version: Set(item.version),
                        deleted: Set(if item.deleted { 1 } else { 0 }),
                        updated_at: Set(now_str.clone()),
                        created_at: Set(Some(now_str)),
                    }
                    .insert(&txn)
                    .await?;
                }
            }
        }

        txn.commit().await?;

        let rows = vault_items::Entity::find()
            .filter(vault_items::Column::UserId.eq(&user_id_str))
            .order_by_asc(vault_items::Column::UpdatedAt)
            .all(&self.db)
            .await?;

        let persisted_head = vault_heads::Entity::find_by_id(&user_id_str)
            .one(&self.db)
            .await?;

        let mut server_epoch = persisted_head
            .as_ref()
            .map(|h| h.vault_epoch.max(0) as u64)
            .unwrap_or(0);
        let mut items = Vec::with_capacity(rows.len());
        for row in rows {
            server_epoch = server_epoch.max(row.version.max(0) as u64);
            let updated_at = DateTime::parse_from_rfc3339(&row.updated_at)
                .map_err(|e| RepoError::Internal(e.to_string()))?
                .with_timezone(&Utc);
            items.push(VaultItemRecord {
                id: row.id,
                kind: row.kind,
                ciphertext: row.ciphertext,
                nonce: row.nonce,
                version: row.version,
                deleted: row.deleted != 0,
                updated_at,
            });
        }

        let (stored_signed_head, stored_identity_hex) = match persisted_head {
            Some(row) => {
                let parsed: VaultStateHead = serde_json::from_str(&row.head_json)
                    .map_err(|e| RepoError::Internal(e.to_string()))?;
                (
                    Some(SignedVaultHead {
                        head: parsed,
                        mqg1_signature_hex: row.mqg1_signature_hex,
                    }),
                    row.identity_mqv1_hex,
                )
            }
            None => (None, None),
        };

        Ok(VaultSyncResult {
            server_epoch,
            signed_vault_head: stored_signed_head,
            identity_mqv1_hex: stored_identity_hex,
            items,
        })
    }
}
