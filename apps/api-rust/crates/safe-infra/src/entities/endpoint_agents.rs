use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "endpoint_agents")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub organization_id: String,
    pub hostname: String,
    pub os_family: String,
    pub os_version: Option<String>,
    pub agent_version: String,
    pub ip_addresses_json: String,
    pub mac_addresses_json: String,
    pub status: String,
    pub isolation_state: String,
    pub sensor_health_json: String,
    pub last_heartbeat_at: String,
    pub enrolled_at: String,
    pub updated_at: Option<String>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {
    #[sea_orm(
        belongs_to = "super::organizations::Entity",
        from = "Column::OrganizationId",
        to = "super::organizations::Column::Id",
        on_delete = "Cascade"
    )]
    Organizations,
    #[sea_orm(has_many = "super::response_actions::Entity")]
    ResponseActions,
}

impl Related<super::organizations::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Organizations.def()
    }
}

impl Related<super::response_actions::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::ResponseActions.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
