use sea_orm_migration::prelude::*;

use super::m20261229_000001_iam_and_tenants::{Organizations, Users};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 1. Zero-Knowledge Encrypted Vault Items (passwords, TOTP, passkeys, notes)
        manager
            .create_table(
                Table::create()
                    .table(VaultItems::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(VaultItems::Id).text().not_null())
                    .col(ColumnDef::new(VaultItems::UserId).text().not_null())
                    .col(ColumnDef::new(VaultItems::OrganizationId).text().not_null())
                    .col(ColumnDef::new(VaultItems::Kind).text().not_null())
                    .col(ColumnDef::new(VaultItems::Ciphertext).text().not_null())
                    .col(ColumnDef::new(VaultItems::Nonce).text().not_null())
                    .col(
                        ColumnDef::new(VaultItems::KeyVersion)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(ColumnDef::new(VaultItems::Version).big_integer().not_null())
                    .col(
                        ColumnDef::new(VaultItems::Deleted)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(ColumnDef::new(VaultItems::UpdatedAt).text().not_null())
                    .col(ColumnDef::new(VaultItems::CreatedAt).text())
                    .primary_key(Index::create().col(VaultItems::Id).col(VaultItems::UserId))
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_vault_user")
                            .from(VaultItems::Table, VaultItems::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_vault_org")
                            .from(VaultItems::Table, VaultItems::OrganizationId)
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
                    .name("idx_vault_user_updated")
                    .table(VaultItems::Table)
                    .col(VaultItems::UserId)
                    .col(VaultItems::UpdatedAt)
                    .to_owned(),
            )
            .await?;

        // 2. Registered Client Devices (Mobile & Desktop seat tracking + push + E2EE)
        manager
            .create_table(
                Table::create()
                    .table(UserDevices::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(UserDevices::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(UserDevices::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(UserDevices::UserId).text())
                    .col(ColumnDef::new(UserDevices::DeviceName).text().not_null())
                    .col(ColumnDef::new(UserDevices::Platform).text().not_null())
                    .col(ColumnDef::new(UserDevices::AppVersion).text())
                    .col(ColumnDef::new(UserDevices::OsVersion).text())
                    .col(ColumnDef::new(UserDevices::PushToken).text())
                    .col(ColumnDef::new(UserDevices::PublicKey).text())
                    .col(
                        ColumnDef::new(UserDevices::TrustStatus)
                            .text()
                            .not_null()
                            .default("trusted"),
                    )
                    .col(ColumnDef::new(UserDevices::LastSeenAt).text().not_null())
                    .col(ColumnDef::new(UserDevices::CreatedAt).text().not_null())
                    .col(ColumnDef::new(UserDevices::UpdatedAt).text())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_devices_org")
                            .from(UserDevices::Table, UserDevices::OrganizationId)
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
                    .name("idx_devices_org_user")
                    .table(UserDevices::Table)
                    .col(UserDevices::OrganizationId)
                    .col(UserDevices::UserId)
                    .to_owned(),
            )
            .await?;

        // 3. Ed25519-Signed Mobile & DNS Rule Bundles
        manager
            .create_table(
                Table::create()
                    .table(RuleBundles::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(RuleBundles::Version)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(RuleBundles::Channel)
                            .text()
                            .not_null()
                            .default("stable"),
                    )
                    .col(ColumnDef::new(RuleBundles::RulesJson).text().not_null())
                    .col(
                        ColumnDef::new(RuleBundles::SignatureEd25519)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(RuleBundles::PublicKeyId).text().not_null())
                    .col(ColumnDef::new(RuleBundles::RulesCount).integer().not_null())
                    .col(ColumnDef::new(RuleBundles::ChecksumSha256).text())
                    .col(ColumnDef::new(RuleBundles::MinAppVersion).text())
                    .col(
                        ColumnDef::new(RuleBundles::IsActive)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(ColumnDef::new(RuleBundles::PublishedAt).text().not_null())
                    .col(ColumnDef::new(RuleBundles::CreatedAt).text())
                    .to_owned(),
            )
            .await?;

        // 4. Mobile Threat Feedback Loop (False positive / scam reporting)
        manager
            .create_table(
                Table::create()
                    .table(FeedbackEntries::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(FeedbackEntries::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(FeedbackEntries::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(FeedbackEntries::UserId).text())
                    .col(ColumnDef::new(FeedbackEntries::DeviceId).text())
                    .col(ColumnDef::new(FeedbackEntries::TargetId).text().not_null())
                    .col(
                        ColumnDef::new(FeedbackEntries::TargetKind)
                            .text()
                            .not_null()
                            .default("unknown"),
                    )
                    .col(ColumnDef::new(FeedbackEntries::Verdict).text().not_null())
                    .col(ColumnDef::new(FeedbackEntries::Confidence).integer())
                    .col(ColumnDef::new(FeedbackEntries::Notes).text())
                    .col(
                        ColumnDef::new(FeedbackEntries::MetadataJson)
                            .text()
                            .not_null()
                            .default("{}"),
                    )
                    .col(
                        ColumnDef::new(FeedbackEntries::ReviewedStatus)
                            .text()
                            .not_null()
                            .default("pending"),
                    )
                    .col(ColumnDef::new(FeedbackEntries::CreatedAt).text().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_feedback_org_created")
                    .table(FeedbackEntries::Table)
                    .col(FeedbackEntries::OrganizationId)
                    .col(FeedbackEntries::CreatedAt)
                    .to_owned(),
            )
            .await?;

        // 5. Mobile Scan Events (Consented Scam Alert Center sync)
        manager
            .create_table(
                Table::create()
                    .table(MobileScanEvents::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(MobileScanEvents::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(
                        ColumnDef::new(MobileScanEvents::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(MobileScanEvents::UserId).text())
                    .col(ColumnDef::new(MobileScanEvents::DeviceId).text())
                    .col(ColumnDef::new(MobileScanEvents::ScanType).text().not_null())
                    .col(
                        ColumnDef::new(MobileScanEvents::RiskLevel)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(MobileScanEvents::Verdict).text().not_null())
                    .col(
                        ColumnDef::new(MobileScanEvents::TargetHash)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(MobileScanEvents::Summary).text().not_null())
                    .col(
                        ColumnDef::new(MobileScanEvents::CreatedAt)
                            .text()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_mobile_scan_org")
                            .from(MobileScanEvents::Table, MobileScanEvents::OrganizationId)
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
                    .name("idx_mobile_scan_org_created")
                    .table(MobileScanEvents::Table)
                    .col(MobileScanEvents::OrganizationId)
                    .col(MobileScanEvents::CreatedAt)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(MobileScanEvents::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(FeedbackEntries::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(RuleBundles::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(UserDevices::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(VaultItems::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
enum VaultItems {
    Table,
    Id,
    UserId,
    OrganizationId,
    Kind,
    Ciphertext,
    Nonce,
    KeyVersion,
    Version,
    Deleted,
    UpdatedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum UserDevices {
    Table,
    Id,
    OrganizationId,
    UserId,
    DeviceName,
    Platform,
    AppVersion,
    OsVersion,
    PushToken,
    PublicKey,
    TrustStatus,
    LastSeenAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum RuleBundles {
    Table,
    Version,
    Channel,
    RulesJson,
    SignatureEd25519,
    PublicKeyId,
    RulesCount,
    ChecksumSha256,
    MinAppVersion,
    IsActive,
    PublishedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum FeedbackEntries {
    Table,
    Id,
    OrganizationId,
    UserId,
    DeviceId,
    TargetId,
    TargetKind,
    Verdict,
    Confidence,
    Notes,
    MetadataJson,
    ReviewedStatus,
    CreatedAt,
}

#[derive(DeriveIden)]
enum MobileScanEvents {
    Table,
    Id,
    OrganizationId,
    UserId,
    DeviceId,
    ScanType,
    RiskLevel,
    Verdict,
    TargetHash,
    Summary,
    CreatedAt,
}
