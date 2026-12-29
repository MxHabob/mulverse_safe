use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "feedback_entries")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub organization_id: String,
    pub user_id: Option<String>,
    pub device_id: Option<String>,
    pub target_id: String,
    pub target_kind: String,
    pub verdict: String,
    pub confidence: Option<i32>,
    pub notes: Option<String>,
    pub metadata_json: String,
    pub reviewed_status: String,
    pub created_at: String,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
