use safe_infra::db::connect_database;
use safe_infra::repositories::MobileRepository;
use std::path::PathBuf;
use std::time::Duration;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "safe_worker=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let data_dir = std::env::var("SAFE_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"));
    let _ = std::fs::create_dir_all(&data_dir);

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
        .expect("Failed to connect safe-worker database");
    let mobile = MobileRepository::new(db, &jwt_secret);
    if let Err(err) = mobile.ensure_default_rule_bundle().await {
        tracing::warn!("Failed to ensure default mobile rule bundle: {err:?}");
    }

    tracing::info!(
        "Mulverse Safe Worker running (SOC correlation, Ed25519 rule sync, legacy monitor)"
    );

    let mut ticker = tokio::time::interval(Duration::from_secs(60));
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                if let Err(err) = mobile.ensure_default_rule_bundle().await {
                    tracing::warn!("Periodic rule bundle sync warning: {err:?}");
                }
            }
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("Mulverse Safe Worker shutting down...");
                break;
            }
        }
    }
}
