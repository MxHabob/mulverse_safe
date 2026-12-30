use sea_orm_migration::prelude::*;

use super::m20261229_000001_iam_and_tenants::Organizations;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 1. Organization License & Entitlement Snapshots (Synced with Mulverse)
        manager
            .create_table(
                Table::create()
                    .table(LicenseSnapshots::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(LicenseSnapshots::OrganizationId)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(LicenseSnapshots::LicenseKeyId).text())
                    .col(ColumnDef::new(LicenseSnapshots::PlanCode).text().not_null())
                    .col(ColumnDef::new(LicenseSnapshots::Status).text().not_null())
                    .col(
                        ColumnDef::new(LicenseSnapshots::SeatsLimit)
                            .integer()
                            .not_null()
                            .default(5),
                    )
                    .col(
                        ColumnDef::new(LicenseSnapshots::DevicesLimit)
                            .integer()
                            .not_null()
                            .default(10),
                    )
                    .col(
                        ColumnDef::new(LicenseSnapshots::FeaturesJson)
                            .text()
                            .not_null()
                            .default("{}"),
                    )
                    .col(ColumnDef::new(LicenseSnapshots::SignedPayload).text())
                    .col(ColumnDef::new(LicenseSnapshots::ValidFrom).text())
                    .col(ColumnDef::new(LicenseSnapshots::ValidUntil).text())
                    .col(
                        ColumnDef::new(LicenseSnapshots::LastSyncedAt)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(LicenseSnapshots::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_license_org")
                            .from(LicenseSnapshots::Table, LicenseSnapshots::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 2. Outbound Webhook Endpoints (SIEM / Slack / SOAR integrations)
        manager
            .create_table(
                Table::create()
                    .table(WebhookEndpoints::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(WebhookEndpoints::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(WebhookEndpoints::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(WebhookEndpoints::Name).text().not_null())
                    .col(ColumnDef::new(WebhookEndpoints::Url).text().not_null())
                    .col(
                        ColumnDef::new(WebhookEndpoints::SecretHash)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(WebhookEndpoints::EventsJson)
                            .text()
                            .not_null()
                            .default("[]"),
                    )
                    .col(
                        ColumnDef::new(WebhookEndpoints::IsActive)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(ColumnDef::new(WebhookEndpoints::LastDeliveryAt).text())
                    .col(
                        ColumnDef::new(WebhookEndpoints::FailureCount)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(WebhookEndpoints::CreatedAt)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(WebhookEndpoints::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_webhooks_org")
                            .from(WebhookEndpoints::Table, WebhookEndpoints::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 3. Notification Routing Preferences
        manager
            .create_table(
                Table::create()
                    .table(NotificationPreferences::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(NotificationPreferences::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(NotificationPreferences::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(NotificationPreferences::UserId).text())
                    .col(
                        ColumnDef::new(NotificationPreferences::Channel)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(NotificationPreferences::MinSeverity)
                            .text()
                            .not_null()
                            .default("high"),
                    )
                    .col(
                        ColumnDef::new(NotificationPreferences::Enabled)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(
                        ColumnDef::new(NotificationPreferences::ConfigJson)
                            .text()
                            .not_null()
                            .default("{}"),
                    )
                    .col(
                        ColumnDef::new(NotificationPreferences::UpdatedAt)
                            .text()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_notif_prefs_org")
                            .from(
                                NotificationPreferences::Table,
                                NotificationPreferences::OrganizationId,
                            )
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(NotificationPreferences::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(WebhookEndpoints::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(LicenseSnapshots::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum LicenseSnapshots {
    Table,
    OrganizationId,
    LicenseKeyId,
    PlanCode,
    Status,
    SeatsLimit,
    DevicesLimit,
    FeaturesJson,
    SignedPayload,
    ValidFrom,
    ValidUntil,
    LastSyncedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum WebhookEndpoints {
    Table,
    Id,
    OrganizationId,
    Name,
    Url,
    SecretHash,
    EventsJson,
    IsActive,
    LastDeliveryAt,
    FailureCount,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum NotificationPreferences {
    Table,
    Id,
    OrganizationId,
    UserId,
    Channel,
    MinSeverity,
    Enabled,
    ConfigJson,
    UpdatedAt,
}
