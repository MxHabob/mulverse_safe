use safe_app::ports::license::LicenseRuntime;
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use safe_infra::db::connect_database;
use safe_infra::repositories::{
    AuditRepository, AuthRepository, LegacyRepository, MobileRepository, VaultRepository,
};
use sea_orm::DatabaseConnection;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub monitor: crate::access::Monitor,
    pub license: Arc<dyn LicenseRuntime>,
    pub db: DatabaseConnection,
    pub auth: Arc<AuthRepository>,
    pub vault: Arc<VaultRepository>,
    pub legacy: Arc<LegacyRepository>,
    pub mobile: Arc<MobileRepository>,
    pub audit: Arc<AuditRepository>,
}

impl AppState {
    pub async fn from_env() -> Self {
        let requested_dir = std::env::var("SAFE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"));
        let data_dir = if std::fs::create_dir_all(&requested_dir).is_ok() {
            requested_dir
        } else {
            let fallback = std::env::temp_dir().join("mulverse-safe");
            tracing::warn!(
                "SAFE_DATA_DIR ({}) is not writable; falling back to {}",
                requested_dir.display(),
                fallback.display()
            );
            let _ = std::fs::create_dir_all(&fallback);
            fallback
        };

        let mulverse_url = std::env::var("MULVERSE_API_URL")
            .unwrap_or_else(|_| "https://api.mulverse.com".to_string());

        let runtime = Arc::new(
            MulverseLicenseRuntime::new(&data_dir, env!("CARGO_PKG_VERSION"), Some(&mulverse_url))
                .expect("Failed to initialize MulverseLicenseRuntime"),
        );
        if let Err(err) = runtime.initialize().await {
            tracing::warn!("License runtime initialization warning: {err}");
        }

        let db_url = std::env::var("DATABASE_URL").unwrap_or_else(|_| {
            format!(
                "sqlite://{}?mode=rwc",
                data_dir.join("safe-saas.db").display()
            )
        });
        let jwt_secret = std::env::var("JWT_SECRET")
            .unwrap_or_else(|_| "mulverse-safe-dev-jwt-secret-change-in-production".to_string());

        let db = connect_database(&db_url)
            .await
            .expect("Failed to connect and migrate database");

        let auth = Arc::new(AuthRepository::new(db.clone(), jwt_secret.clone()));
        let vault = Arc::new(VaultRepository::new(db.clone()));
        let legacy = Arc::new(LegacyRepository::new(db.clone()));
        let mobile = Arc::new(MobileRepository::new(db.clone(), &jwt_secret));
        mobile
            .ensure_default_rule_bundle()
            .await
            .expect("Failed to seed default rule bundle");
        let audit = Arc::new(AuditRepository::new(db.clone()));

        Self {
            license: runtime,
            monitor: crate::access::Monitoring::from_env().await,
            db,
            auth,
            vault,
            legacy,
            mobile,
            audit,
        }
    }
}
