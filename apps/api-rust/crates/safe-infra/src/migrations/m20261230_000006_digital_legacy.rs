use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(LegacyPlans::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(LegacyPlans::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(LegacyPlans::OwnerUserId).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::OrganizationId).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::Mode).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::WrappedVmk).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::WrappedVmkNonce).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::ShareCCiphertext).text())
                    .col(ColumnDef::new(LegacyPlans::Threshold).integer().not_null().default(2))
                    .col(ColumnDef::new(LegacyPlans::TotalShares).integer().not_null().default(3))
                    .col(ColumnDef::new(LegacyPlans::SilenceDays).integer().not_null().default(60))
                    .col(ColumnDef::new(LegacyPlans::GraceHours).integer().not_null().default(72))
                    .col(ColumnDef::new(LegacyPlans::LastOwnerHeartbeatAt).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::Status).text().not_null().default("active"))
                    .col(ColumnDef::new(LegacyPlans::KeyVersion).integer().not_null().default(1))
                    .col(ColumnDef::new(LegacyPlans::CreatedAt).text().not_null())
                    .col(ColumnDef::new(LegacyPlans::UpdatedAt).text().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_legacy_plans_owner_status")
                    .table(LegacyPlans::Table)
                    .col(LegacyPlans::OwnerUserId)
                    .col(LegacyPlans::Status)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(LegacyHeirs::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(LegacyHeirs::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(LegacyHeirs::PlanId).text().not_null())
                    .col(ColumnDef::new(LegacyHeirs::HeirEmail).text().not_null())
                    .col(ColumnDef::new(LegacyHeirs::HeirName).text().not_null())
                    .col(ColumnDef::new(LegacyHeirs::HeirUserId).text())
                    .col(ColumnDef::new(LegacyHeirs::ShareIndex).integer().not_null())
                    .col(ColumnDef::new(LegacyHeirs::Role).text().not_null())
                    .col(ColumnDef::new(LegacyHeirs::Status).text().not_null().default("pending"))
                    .col(ColumnDef::new(LegacyHeirs::AcceptedAt).text())
                    .col(ColumnDef::new(LegacyHeirs::CreatedAt).text().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_legacy_heirs_plan")
                    .table(LegacyHeirs::Table)
                    .col(LegacyHeirs::PlanId)
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_legacy_heirs_email")
                    .table(LegacyHeirs::Table)
                    .col(LegacyHeirs::HeirEmail)
                    .to_owned(),
            )
            .await?;

        manager
            .create_table(
                Table::create()
                    .table(LegacyUnlockRequests::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(LegacyUnlockRequests::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(LegacyUnlockRequests::PlanId).text().not_null())
                    .col(ColumnDef::new(LegacyUnlockRequests::HeirEmail).text().not_null())
                    .col(
                        ColumnDef::new(LegacyUnlockRequests::VerificationMethod)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(LegacyUnlockRequests::Status)
                            .text()
                            .not_null()
                            .default("pending"),
                    )
                    .col(
                        ColumnDef::new(LegacyUnlockRequests::OwnerWasActive)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(ColumnDef::new(LegacyUnlockRequests::UnlockAt).text().not_null())
                    .col(ColumnDef::new(LegacyUnlockRequests::ResolvedAt).text())
                    .col(ColumnDef::new(LegacyUnlockRequests::CreatedAt).text().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_legacy_unlock_plan_status")
                    .table(LegacyUnlockRequests::Table)
                    .col(LegacyUnlockRequests::PlanId)
                    .col(LegacyUnlockRequests::Status)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(LegacyUnlockRequests::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(LegacyHeirs::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(LegacyPlans::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum LegacyPlans {
    Table,
    Id,
    OwnerUserId,
    OrganizationId,
    Mode,
    WrappedVmk,
    WrappedVmkNonce,
    ShareCCiphertext,
    Threshold,
    TotalShares,
    SilenceDays,
    GraceHours,
    LastOwnerHeartbeatAt,
    Status,
    KeyVersion,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum LegacyHeirs {
    Table,
    Id,
    PlanId,
    HeirEmail,
    HeirName,
    HeirUserId,
    ShareIndex,
    Role,
    Status,
    AcceptedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum LegacyUnlockRequests {
    Table,
    Id,
    PlanId,
    HeirEmail,
    VerificationMethod,
    Status,
    OwnerWasActive,
    UnlockAt,
    ResolvedAt,
    CreatedAt,
}
