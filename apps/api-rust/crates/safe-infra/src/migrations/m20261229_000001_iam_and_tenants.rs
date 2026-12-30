use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        // 1. Organizations (Multi-tenant root)
        manager
            .create_table(
                Table::create()
                    .table(Organizations::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(Organizations::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(Organizations::Name).text().not_null())
                    .col(
                        ColumnDef::new(Organizations::Slug)
                            .text()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(Organizations::PlanTier)
                            .text()
                            .not_null()
                            .default("free"),
                    )
                    .col(
                        ColumnDef::new(Organizations::Status)
                            .text()
                            .not_null()
                            .default("active"),
                    )
                    .col(
                        ColumnDef::new(Organizations::SettingsJson)
                            .text()
                            .not_null()
                            .default("{}"),
                    )
                    .col(
                        ColumnDef::new(Organizations::MaxSeats)
                            .integer()
                            .not_null()
                            .default(5),
                    )
                    .col(
                        ColumnDef::new(Organizations::MaxDevices)
                            .integer()
                            .not_null()
                            .default(10),
                    )
                    .col(ColumnDef::new(Organizations::CreatedAt).text().not_null())
                    .col(ColumnDef::new(Organizations::UpdatedAt).text())
                    .col(ColumnDef::new(Organizations::DeletedAt).text())
                    .to_owned(),
            )
            .await?;

        // 2. Users (Global user identities)
        manager
            .create_table(
                Table::create()
                    .table(Users::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(Users::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(Users::Email).text().not_null().unique_key())
                    .col(ColumnDef::new(Users::DisplayName).text().not_null())
                    .col(ColumnDef::new(Users::PasswordHash).text().not_null())
                    .col(ColumnDef::new(Users::AvatarUrl).text())
                    .col(
                        ColumnDef::new(Users::Locale)
                            .text()
                            .not_null()
                            .default("ar"),
                    )
                    .col(
                        ColumnDef::new(Users::MfaEnabled)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(ColumnDef::new(Users::MfaSecretEnc).text())
                    .col(ColumnDef::new(Users::EmailVerifiedAt).text())
                    .col(
                        ColumnDef::new(Users::Status)
                            .text()
                            .not_null()
                            .default("active"),
                    )
                    .col(ColumnDef::new(Users::LastLoginAt).text())
                    .col(ColumnDef::new(Users::CreatedAt).text().not_null())
                    .col(ColumnDef::new(Users::UpdatedAt).text())
                    .col(ColumnDef::new(Users::DeletedAt).text())
                    .to_owned(),
            )
            .await?;

        // 3. Memberships (RBAC mapping users <-> organizations)
        manager
            .create_table(
                Table::create()
                    .table(Memberships::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(Memberships::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(Memberships::UserId).text().not_null())
                    .col(
                        ColumnDef::new(Memberships::Role)
                            .text()
                            .not_null()
                            .default("member"),
                    )
                    .col(ColumnDef::new(Memberships::InvitedBy).text())
                    .col(ColumnDef::new(Memberships::CreatedAt).text().not_null())
                    .col(ColumnDef::new(Memberships::UpdatedAt).text())
                    .primary_key(
                        Index::create()
                            .col(Memberships::OrganizationId)
                            .col(Memberships::UserId),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_memberships_org")
                            .from(Memberships::Table, Memberships::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_memberships_user")
                            .from(Memberships::Table, Memberships::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_memberships_user")
                    .table(Memberships::Table)
                    .col(Memberships::UserId)
                    .to_owned(),
            )
            .await?;

        // 4. User Sessions (Refresh token rotation & reuse detection)
        manager
            .create_table(
                Table::create()
                    .table(UserSessions::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(UserSessions::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(UserSessions::UserId).text().not_null())
                    .col(
                        ColumnDef::new(UserSessions::OrganizationId)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(UserSessions::RefreshTokenHash)
                            .text()
                            .not_null()
                            .unique_key(),
                    )
                    .col(ColumnDef::new(UserSessions::TokenFamilyId).text())
                    .col(ColumnDef::new(UserSessions::DeviceName).text())
                    .col(ColumnDef::new(UserSessions::DeviceOs).text())
                    .col(ColumnDef::new(UserSessions::IpAddress).text())
                    .col(ColumnDef::new(UserSessions::UserAgent).text())
                    .col(ColumnDef::new(UserSessions::ExpiresAt).text().not_null())
                    .col(
                        ColumnDef::new(UserSessions::Revoked)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(ColumnDef::new(UserSessions::RevokedAt).text())
                    .col(ColumnDef::new(UserSessions::LastUsedAt).text())
                    .col(ColumnDef::new(UserSessions::CreatedAt).text().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_sessions_user")
                            .from(UserSessions::Table, UserSessions::UserId)
                            .to(Users::Table, Users::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_sessions_org")
                            .from(UserSessions::Table, UserSessions::OrganizationId)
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
                    .name("idx_sessions_user_revoked")
                    .table(UserSessions::Table)
                    .col(UserSessions::UserId)
                    .col(UserSessions::Revoked)
                    .to_owned(),
            )
            .await?;

        // 5. API Keys (Scoped machine/CI/SIEM tokens)
        manager
            .create_table(
                Table::create()
                    .table(ApiKeys::Table)
                    .if_not_exists()
                    .col(ColumnDef::new(ApiKeys::Id).text().not_null().primary_key())
                    .col(ColumnDef::new(ApiKeys::OrganizationId).text().not_null())
                    .col(ColumnDef::new(ApiKeys::CreatedBy).text())
                    .col(ColumnDef::new(ApiKeys::Name).text().not_null())
                    .col(ColumnDef::new(ApiKeys::KeyPrefix).text().not_null())
                    .col(
                        ColumnDef::new(ApiKeys::KeyHash)
                            .text()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(ApiKeys::ScopesJson)
                            .text()
                            .not_null()
                            .default("[]"),
                    )
                    .col(ColumnDef::new(ApiKeys::ExpiresAt).text())
                    .col(ColumnDef::new(ApiKeys::LastUsedAt).text())
                    .col(
                        ColumnDef::new(ApiKeys::Revoked)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(ColumnDef::new(ApiKeys::CreatedAt).text().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_api_keys_org")
                            .from(ApiKeys::Table, ApiKeys::OrganizationId)
                            .to(Organizations::Table, Organizations::Id)
                            .on_delete(ForeignKeyAction::Cascade),
                    )
                    .to_owned(),
            )
            .await?;

        // 6. Audit Logs (Immutable compliance trail)
        manager
            .create_table(
                Table::create()
                    .table(AuditLogs::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(AuditLogs::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(AuditLogs::OrganizationId).text().not_null())
                    .col(ColumnDef::new(AuditLogs::UserId).text().not_null())
                    .col(
                        ColumnDef::new(AuditLogs::ActorType)
                            .text()
                            .not_null()
                            .default("user"),
                    )
                    .col(ColumnDef::new(AuditLogs::Action).text().not_null())
                    .col(
                        ColumnDef::new(AuditLogs::TargetType)
                            .text()
                            .not_null()
                            .default("resource"),
                    )
                    .col(ColumnDef::new(AuditLogs::Target).text().not_null())
                    .col(
                        ColumnDef::new(AuditLogs::MetadataJson)
                            .text()
                            .not_null()
                            .default("{}"),
                    )
                    .col(ColumnDef::new(AuditLogs::IpAddress).text())
                    .col(ColumnDef::new(AuditLogs::CreatedAt).text().not_null())
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_audit_logs_org")
                            .from(AuditLogs::Table, AuditLogs::OrganizationId)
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
                    .name("idx_audit_logs_org_created")
                    .table(AuditLogs::Table)
                    .col(AuditLogs::OrganizationId)
                    .col(AuditLogs::CreatedAt)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(Table::drop().table(AuditLogs::Table).if_exists().to_owned())
            .await?;
        manager
            .drop_table(Table::drop().table(ApiKeys::Table).if_exists().to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(UserSessions::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(Memberships::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        manager
            .drop_table(Table::drop().table(Users::Table).if_exists().to_owned())
            .await?;
        manager
            .drop_table(
                Table::drop()
                    .table(Organizations::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await?;
        Ok(())
    }
}

#[derive(DeriveIden)]
pub enum Organizations {
    Table,
    Id,
    Name,
    Slug,
    PlanTier,
    Status,
    SettingsJson,
    MaxSeats,
    MaxDevices,
    CreatedAt,
    UpdatedAt,
    DeletedAt,
}

#[derive(DeriveIden)]
pub enum Users {
    Table,
    Id,
    Email,
    DisplayName,
    PasswordHash,
    AvatarUrl,
    Locale,
    MfaEnabled,
    MfaSecretEnc,
    EmailVerifiedAt,
    Status,
    LastLoginAt,
    CreatedAt,
    UpdatedAt,
    DeletedAt,
}

#[derive(DeriveIden)]
enum Memberships {
    Table,
    OrganizationId,
    UserId,
    Role,
    InvitedBy,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum UserSessions {
    Table,
    Id,
    UserId,
    OrganizationId,
    RefreshTokenHash,
    TokenFamilyId,
    DeviceName,
    DeviceOs,
    IpAddress,
    UserAgent,
    ExpiresAt,
    Revoked,
    RevokedAt,
    LastUsedAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum ApiKeys {
    Table,
    Id,
    OrganizationId,
    CreatedBy,
    Name,
    KeyPrefix,
    KeyHash,
    ScopesJson,
    ExpiresAt,
    LastUsedAt,
    Revoked,
    CreatedAt,
}

#[derive(DeriveIden)]
enum AuditLogs {
    Table,
    Id,
    OrganizationId,
    UserId,
    ActorType,
    Action,
    TargetType,
    Target,
    MetadataJson,
    IpAddress,
    CreatedAt,
}
