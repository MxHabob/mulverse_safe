use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "vault_heads")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub user_id: String,
    pub organization_id: String,
    pub vault_id: String,
    pub vault_epoch: i64,
    pub key_version: i32,
    pub item_count: i64,
    pub merkle_root_hex: String,
    pub head_json: String,
    pub mqg1_signature_hex: String,
    pub identity_mqv1_hex: Option<String>,
    pub updated_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
