use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "legacy_plans")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub owner_user_id: String,
    pub organization_id: String,
    pub mode: String,
    pub wrapped_vmk: String,
    pub wrapped_vmk_nonce: String,
    pub share_c_ciphertext: Option<String>,
    pub threshold: i32,
    pub total_shares: i32,
    pub silence_days: i32,
    pub grace_hours: i32,
    pub last_owner_heartbeat_at: String,
    pub status: String,
    pub key_version: i32,
    pub manifest_json: Option<String>,
    pub manifest_mqg1: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
