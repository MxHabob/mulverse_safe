use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(VaultHeads::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(VaultHeads::UserId)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(VaultHeads::OrganizationId).text().not_null())
                    .col(ColumnDef::new(VaultHeads::VaultId).text().not_null())
                    .col(
                        ColumnDef::new(VaultHeads::VaultEpoch)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(VaultHeads::KeyVersion)
                            .integer()
                            .not_null()
                            .default(1),
                    )
                    .col(
                        ColumnDef::new(VaultHeads::ItemCount)
                            .big_integer()
                            .not_null()
                            .default(0),
                    )
                    .col(ColumnDef::new(VaultHeads::MerkleRootHex).text().not_null())
                    .col(ColumnDef::new(VaultHeads::HeadJson).text().not_null())
                    .col(
                        ColumnDef::new(VaultHeads::Mqg1SignatureHex)
                            .text()
                            .not_null(),
                    )
                    .col(ColumnDef::new(VaultHeads::IdentityMqv1Hex).text())
                    .col(ColumnDef::new(VaultHeads::UpdatedAt).text().not_null())
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_vault_heads_org")
                    .table(VaultHeads::Table)
                    .col(VaultHeads::OrganizationId)
                    .to_owned(),
            )
            .await?;

        // SQLite requires one ADD COLUMN per ALTER TABLE statement.
        manager
            .alter_table(
                Table::alter()
                    .table(LegacyPlans::Table)
                    .add_column(ColumnDef::new(LegacyPlans::ManifestJson).text())
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(LegacyPlans::Table)
                    .add_column(ColumnDef::new(LegacyPlans::ManifestMqg1).text())
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(LegacyPlans::Table)
                    .drop_column(LegacyPlans::ManifestMqg1)
                    .to_owned(),
            )
            .await?;

        manager
            .alter_table(
                Table::alter()
                    .table(LegacyPlans::Table)
                    .drop_column(LegacyPlans::ManifestJson)
                    .to_owned(),
            )
            .await?;

        manager
            .drop_table(
                Table::drop()
                    .table(VaultHeads::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum VaultHeads {
    Table,
    UserId,
    OrganizationId,
    VaultId,
    VaultEpoch,
    KeyVersion,
    ItemCount,
    MerkleRootHex,
    HeadJson,
    Mqg1SignatureHex,
    IdentityMqv1Hex,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum LegacyPlans {
    Table,
    ManifestJson,
    ManifestMqg1,
}
