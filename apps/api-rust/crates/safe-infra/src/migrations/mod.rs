pub use sea_orm_migration::prelude::*;

mod m20261229_000001_iam_and_tenants;
mod m20261229_000002_zero_knowledge_vault_and_mobile;
mod m20261229_000003_enterprise_security_and_telemetry;
mod m20261229_000004_licensing_billing_and_webhooks;
mod m20261230_000005_email_otp_challenges;
mod m20261230_000006_digital_legacy;
mod m20261231_000007_vault_heads_and_legacy_manifests;

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261229_000001_iam_and_tenants::Migration),
            Box::new(m20261229_000002_zero_knowledge_vault_and_mobile::Migration),
            Box::new(m20261229_000003_enterprise_security_and_telemetry::Migration),
            Box::new(m20261229_000004_licensing_billing_and_webhooks::Migration),
            Box::new(m20261230_000005_email_otp_challenges::Migration),
            Box::new(m20261230_000006_digital_legacy::Migration),
            Box::new(m20261231_000007_vault_heads_and_legacy_manifests::Migration),
        ]
    }
}
