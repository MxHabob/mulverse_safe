use chrono::Utc;
use sea_orm::{ActiveModelTrait, ActiveValue::Set, DatabaseConnection};
use uuid::Uuid;

use super::RepoError;
use crate::entities::audit_logs;

#[derive(Clone)]
pub struct AuditRepository {
    db: DatabaseConnection,
}

impl AuditRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn record(
        &self,
        organization_id: Uuid,
        user_id: Uuid,
        action: &str,
        target_type: &str,
        target: &str,
        metadata_json: serde_json::Value,
    ) -> Result<Uuid, RepoError> {
        let id = Uuid::new_v4();
        let entry = audit_logs::ActiveModel {
            id: Set(id.to_string()),
            organization_id: Set(organization_id.to_string()),
            user_id: Set(user_id.to_string()),
            actor_type: Set("user".to_string()),
            action: Set(action.to_string()),
            target_type: Set(target_type.to_string()),
            target: Set(target.to_string()),
            metadata_json: Set(metadata_json.to_string()),
            ip_address: Set(None),
            created_at: Set(Utc::now().to_rfc3339()),
        };
        entry.insert(&self.db).await?;
        Ok(id)
    }
}
