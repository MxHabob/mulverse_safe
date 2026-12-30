use chrono::{DateTime, Utc};
use sea_orm::{
    ActiveModelTrait, ActiveValue::Set, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RepoError;
use crate::entities::vault_items;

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
            .sync_vault_checked(user_id, org_id, None, incoming)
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
        let user_id_str = user_id.to_string();
        let org_id_str = org_id.to_string();
        let txn = self.db.begin().await?;

        let current_rows = vault_items::Entity::find()
            .filter(vault_items::Column::UserId.eq(&user_id_str))
            .all(&txn)
            .await?;
        let current_epoch: u64 = current_rows
            .iter()
            .map(|r| r.version.max(0) as u64)
            .max()
            .unwrap_or(0);

        if let Some(expected) = expected_epoch {
            safe_crypto::vault_head::check_server_epoch_advance(current_epoch, Some(expected), None)
                .map_err(|e| RepoError::Conflict(e.to_string()))?;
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

        let mut server_epoch = 0u64;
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
        Ok(VaultSyncResult {
            server_epoch,
            items,
        })
    }
}
