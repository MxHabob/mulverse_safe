use sea_orm::{ConnectOptions, ConnectionTrait, Database, DatabaseConnection, DbBackend, DbErr};
use sea_orm_migration::MigratorTrait;
use tokio::sync::Mutex;

static MIGRATION_LOCK: Mutex<()> = Mutex::const_new(());

/// Connects to SQLite or PostgreSQL, configures connection pool and PRAGMAs,
/// and runs all pending SeaORM migrations safely.
pub async fn connect_database(database_url: &str) -> Result<DatabaseConnection, DbErr> {
    let mut options = ConnectOptions::new(database_url);
    options.sqlx_logging(false);
    if database_url.starts_with("sqlite:") {
        options.max_connections(1);
    } else {
        options.max_connections(16).min_connections(2);
    }

    let db = Database::connect(options).await?;

    if db.get_database_backend() == DbBackend::Sqlite {
        for pragma in [
            "PRAGMA foreign_keys = ON;",
            "PRAGMA journal_mode = WAL;",
            "PRAGMA synchronous = NORMAL;",
            "PRAGMA busy_timeout = 5000;",
        ] {
            db.execute_unprepared(pragma).await?;
        }
    }

    let _guard = MIGRATION_LOCK.lock().await;
    crate::migrations::Migrator::up(&db, None).await?;
    Ok(db)
}
