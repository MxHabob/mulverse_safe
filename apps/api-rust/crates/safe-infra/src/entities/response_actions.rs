use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "response_actions")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub organization_id: String,
    pub agent_id: String,
    pub incident_id: Option<String>,
    pub issued_by: Option<String>,
    pub action_type: String,
    pub parameters_json: String,
    pub status: String,
    pub result_json: Option<String>,
    pub issued_at: String,
    pub acknowledged_at: Option<String>,
    pub completed_at: Option<String>,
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
    #[sea_orm(
        belongs_to = "super::endpoint_agents::Entity",
        from = "Column::AgentId",
        to = "super::endpoint_agents::Column::Id",
        on_delete = "Cascade"
    )]
    EndpointAgents,
}

impl Related<super::organizations::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::Organizations.def()
    }
}

impl Related<super::endpoint_agents::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::EndpointAgents.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}
