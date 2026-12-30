use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(EmailOtpChallenges::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(EmailOtpChallenges::Id)
                            .text()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(EmailOtpChallenges::Email).text().not_null())
                    .col(
                        ColumnDef::new(EmailOtpChallenges::CodeHash)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(EmailOtpChallenges::Attempts)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(EmailOtpChallenges::Consumed)
                            .integer()
                            .not_null()
                            .default(0),
                    )
                    .col(
                        ColumnDef::new(EmailOtpChallenges::ExpiresAt)
                            .text()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(EmailOtpChallenges::CreatedAt)
                            .text()
                            .not_null(),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .if_not_exists()
                    .name("idx_email_otp_email_created")
                    .table(EmailOtpChallenges::Table)
                    .col(EmailOtpChallenges::Email)
                    .col(EmailOtpChallenges::CreatedAt)
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(EmailOtpChallenges::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum EmailOtpChallenges {
    Table,
    Id,
    Email,
    CodeHash,
    Attempts,
    Consumed,
    ExpiresAt,
    CreatedAt,
}
