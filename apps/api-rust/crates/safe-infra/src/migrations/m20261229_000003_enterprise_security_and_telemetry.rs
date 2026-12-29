use sea_orm_migration::prelude::*;

use super::m20261229_000001_iam_and_tenants::Organizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 1. Endpoint Agents (Enterprise hosts running safe-agent / Zeek / Pcap)
        manager
            .create_table(
                Table::create()
                    .table(EndpointAgents::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(EndpointAgents::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(EndpointAgents::OrganizationId).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::Hostname).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::OsFamily).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::OsVersion).text())
                    .col(ColumnDef::new(EndpointAgents::AgentVersion).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::IpAddressesJson).text().not_null().default("[]"))
                    .col(ColumnDef::new(EndpointAgents::MacAddressesJson).text().not_null().default("[]"))
                    .col(ColumnDef::new(EndpointAgents::Status).text().not_null().default("online"))
                    .col(ColumnDef::new(EndpointAgents::IsolationState).text().not_null().default("normal"))
                    .col(ColumnDef::new(EndpointAgents::SensorHealthJson).text().not_null().default("{}"))
                    .col(ColumnDef::new(EndpointAgents::LastHeartbeatAt).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::EnrolledAt).text().not_null())
                    .col(ColumnDef::new(EndpointAgents::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_agents_org")
                            .from(EndpointAgents::Table, EndpointAgents::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_agents_org_status")
                    .table(EndpointAgents::Table)
                    .col(EndpointAgents::OrganizationId)
                    .col(EndpointAgents::Status)
                    .to_owned(),
            )
            .await?;

        // 2. Security Policies (Defense & detection settings per organization)
        manager
            .create_table(
                Table::create()
                    .table(SecurityPolicies::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(SecurityPolicies::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(SecurityPolicies::OrganizationId).text().not_null())
                    .col(ColumnDef::new(SecurityPolicies::Name).text().not_null())
                    .col(ColumnDef::new(SecurityPolicies::Description).text())
                    .col(ColumnDef::new(SecurityPolicies::IsDefault).integer().not_null().default(0))
                    .col(ColumnDef::new(SecurityPolicies::AutoIsolate).integer().not_null().default(0))
                    .col(ColumnDef::new(SecurityPolicies::DnsBlockingEnabled).integer().not_null().default(1))
                    .col(ColumnDef::new(SecurityPolicies::ZeekEnabled).integer().not_null().default(1))
                    .col(ColumnDef::new(SecurityPolicies::PcapRetentionDays).integer().not_null().default(30))
                    .col(ColumnDef::new(SecurityPolicies::RulesJson).text().not_null().default("{}"))
                    .col(ColumnDef::new(SecurityPolicies::Version).integer().not_null().default(1))
                    .col(ColumnDef::new(SecurityPolicies::CreatedAt).text().not_null())
                    .col(ColumnDef::new(SecurityPolicies::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_policies_org")
                            .from(SecurityPolicies::Table, SecurityPolicies::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 3. Security Incidents (Threat Hunting & Incident Response cases)
        manager
            .create_table(
                Table::create()
                    .table(SecurityIncidents::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(SecurityIncidents::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(SecurityIncidents::OrganizationId).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::AgentId).text())
                    .col(ColumnDef::new(SecurityIncidents::Title).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::Severity).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::Status).text().not_null().default("open"))
                    .col(ColumnDef::new(SecurityIncidents::Category).text().not_null().default("anomaly"))
                    .col(ColumnDef::new(SecurityIncidents::MitreTacticsJson).text().not_null().default("[]"))
                    .col(ColumnDef::new(SecurityIncidents::AssignedTo).text())
                    .col(ColumnDef::new(SecurityIncidents::EvidenceJson).text().not_null().default("{}"))
                    .col(ColumnDef::new(SecurityIncidents::FirstSeenAt).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::LastSeenAt).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::ResolvedAt).text())
                    .col(ColumnDef::new(SecurityIncidents::CreatedAt).text().not_null())
                    .col(ColumnDef::new(SecurityIncidents::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_incidents_org")
                            .from(SecurityIncidents::Table, SecurityIncidents::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_incidents_org_status_sev")
                    .table(SecurityIncidents::Table)
                    .col(SecurityIncidents::OrganizationId)
                    .col(SecurityIncidents::Status)
                    .col(SecurityIncidents::Severity)
                    .to_owned(),
            )
            .await?;

        // 4. Security Alerts (Normalized Zeek / Native eBPF / DNS / File alerts)
        manager
            .create_table(
                Table::create()
                    .table(SecurityAlerts::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(SecurityAlerts::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(SecurityAlerts::OrganizationId).text().not_null())
                    .col(ColumnDef::new(SecurityAlerts::AgentId).text())
                    .col(ColumnDef::new(SecurityAlerts::IncidentId).text())
                    .col(ColumnDef::new(SecurityAlerts::Source).text().not_null())
                    .col(ColumnDef::new(SecurityAlerts::SignatureId).text())
                    .col(ColumnDef::new(SecurityAlerts::Severity).text().not_null())
                    .col(ColumnDef::new(SecurityAlerts::SrcIp).text())
                    .col(ColumnDef::new(SecurityAlerts::SrcPort).integer())
                    .col(ColumnDef::new(SecurityAlerts::DstIp).text())
                    .col(ColumnDef::new(SecurityAlerts::DstPort).integer())
                    .col(ColumnDef::new(SecurityAlerts::Protocol).text())
                    .col(ColumnDef::new(SecurityAlerts::PayloadJson).text().not_null().default("{}"))
                    .col(ColumnDef::new(SecurityAlerts::ObservedAt).text().not_null())
                    .col(ColumnDef::new(SecurityAlerts::CreatedAt).text().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_alerts_org")
                            .from(SecurityAlerts::Table, SecurityAlerts::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_alerts_org_observed")
                    .table(SecurityAlerts::Table)
                    .col(SecurityAlerts::OrganizationId)
                    .col(SecurityAlerts::ObservedAt)
                    .to_owned(),
            )
            .await?;

        // 5. Full Packet Capture (PCAP) Sessions & R2 Object Storage References
        manager
            .create_table(
                Table::create()
                    .table(PcapSessions::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(PcapSessions::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(PcapSessions::OrganizationId).text().not_null())
                    .col(ColumnDef::new(PcapSessions::AgentId).text())
                    .col(ColumnDef::new(PcapSessions::IncidentId).text())
                    .col(ColumnDef::new(PcapSessions::BpfFilter).text())
                    .col(ColumnDef::new(PcapSessions::Status).text().not_null().default("recording"))
                    .col(ColumnDef::new(PcapSessions::PacketCount).big_integer().not_null().default(0))
                    .col(ColumnDef::new(PcapSessions::ByteSize).big_integer().not_null().default(0))
                    .col(ColumnDef::new(PcapSessions::StorageKey).text())
                    .col(ColumnDef::new(PcapSessions::Sha256).text())
                    .col(ColumnDef::new(PcapSessions::StartedAt).text().not_null())
                    .col(ColumnDef::new(PcapSessions::EndedAt).text())
                    .col(ColumnDef::new(PcapSessions::ExpiresAt).text())
                    .col(ColumnDef::new(PcapSessions::CreatedAt).text().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_pcap_org")
                            .from(PcapSessions::Table, PcapSessions::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 6. Response Actions (Audited containment commands dispatched to agents)
        manager
            .create_table(
                Table::create()
                    .table(ResponseActions::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(ResponseActions::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(ResponseActions::OrganizationId).text().not_null())
                    .col(ColumnDef::new(ResponseActions::AgentId).text().not_null())
                    .col(ColumnDef::new(ResponseActions::IncidentId).text())
                    .col(ColumnDef::new(ResponseActions::IssuedBy).text())
                    .col(ColumnDef::new(ResponseActions::ActionType).text().not_null())
                    .col(ColumnDef::new(ResponseActions::ParametersJson).text().not_null().default("{}"))
                    .col(ColumnDef::new(ResponseActions::Status).text().not_null().default("pending"))
                    .col(ColumnDef::new(ResponseActions::ResultJson).text())
                    .col(ColumnDef::new(ResponseActions::IssuedAt).text().not_null())
                    .col(ColumnDef::new(ResponseActions::AcknowledgedAt).text())
                    .col(ColumnDef::new(ResponseActions::CompletedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_response_actions_org")
                            .from(ResponseActions::Table, ResponseActions::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_response_actions_agent")
                            .from(ResponseActions::Table, ResponseActions::AgentId)
                            .to(EndpointAgents::Table, EndpointAgents::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_response_actions_agent_status")
                    .table(ResponseActions::Table)
                    .col(ResponseActions::AgentId)
                    .col(ResponseActions::Status)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.drop_table(Table::drop().table(ResponseActions::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(PcapSessions::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(SecurityAlerts::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(SecurityIncidents::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(SecurityPolicies::Table).if_exists().to_owned()).await?;
        manager.drop_table(Table::drop().table(EndpointAgents::Table).if_exists().to_owned()).await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum EndpointAgents {
    Table,
    Id,
    OrganizationId,
    Hostname,
    OsFamily,
    OsVersion,
    AgentVersion,
    IpAddressesJson,
    MacAddressesJson,
    Status,
    IsolationState,
    SensorHealthJson,
    LastHeartbeatAt,
    EnrolledAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum SecurityPolicies {
    Table,
    Id,
    OrganizationId,
    Name,
    Description,
    IsDefault,
    AutoIsolate,
    DnsBlockingEnabled,
    ZeekEnabled,
    PcapRetentionDays,
    RulesJson,
    Version,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum SecurityIncidents {
    Table,
    Id,
    OrganizationId,
    AgentId,
    Title,
    Severity,
    Status,
    Category,
    MitreTacticsJson,
    AssignedTo,
    EvidenceJson,
    FirstSeenAt,
    LastSeenAt,
    ResolvedAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum SecurityAlerts {
    Table,
    Id,
    OrganizationId,
    AgentId,
    IncidentId,
    Source,
    SignatureId,
    Severity,
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    Protocol,
    PayloadJson,
    ObservedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum PcapSessions {
    Table,
    Id,
    OrganizationId,
    AgentId,
    IncidentId,
    BpfFilter,
    Status,
    PacketCount,
    ByteSize,
    StorageKey,
    Sha256,
    StartedAt,
    EndedAt,
    ExpiresAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum ResponseActions {
    Table,
    Id,
    OrganizationId,
    AgentId,
    IncidentId,
    IssuedBy,
    ActionType,
    ParametersJson,
    Status,
    ResultJson,
    IssuedAt,
    AcknowledgedAt,
    CompletedAt,
}
