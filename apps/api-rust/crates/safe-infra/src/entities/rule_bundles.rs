use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "rule_bundles")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub version: String,
    pub channel: String,
    pub rules_json: String,
    pub signature_ed25519: String,
    pub public_key_id: String,
    pub rules_count: i32,
    pub checksum_sha256: Option<String>,
    pub min_app_version: Option<String>,
    pub is_active: i32,
    pub published_at: String,
    pub created_at: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
