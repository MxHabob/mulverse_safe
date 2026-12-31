use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr};
use sea_orm_migration::MigratorTrait;
use std::time::Duration;
use tokio::sync::Mutex;

static MIGRATION_LOCK: Mutex<()> = Mutex::const_new(());

/// Connects to SQLite or PostgreSQL, configures production connection pooling
/// and PRAGMAs, and runs all pending SeaORM migrations safely.
pub async fn connect_database(database_url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(database_url);
    options.sqlx_logging(false);

    if database_url.starts_with("sqlite:") {
        options.max_connections(1);
    } else {
        let max_conns: u32 = std::env::var("DB_MAX_CONNECTIONS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(32)
            .clamp(4, 200);
        options
            .max_connections(max_conns)
            .min_connections(1)
            .acquire_timeout(Duration::from_secs(5))
            .idle_timeout(Duration::from_secs(60))
            .max_lifetime(Duration::from_secs(900))
            .test_before_acquire(true);
    }

    let db = Database::connect(options).await?;

    if db.get_database_backend() == DbBackend::Sqlite {
        for pragma in [
            "PRAGMA busy_timeout = 10000;",
            "PRAGMA foreign_keys = ON;",
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
        ] {
            db.execute_unprepared(pragma).await?;
        }
    }

    let _guard = MIGRATION_LOCK.lock().await;
    crate::migrations::Migrator::up(&db, None).await?;
    Ok(db)
}
