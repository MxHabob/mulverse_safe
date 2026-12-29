use safe_infra::migrations::{Migrator, MigratorTrait};
use sea_orm::{ConnectOptions, ConnectionTrait, Database, DbBackend};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = std::env::args().nth(1).unwrap_or_else(|| "up".to_string());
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

    let mut options = ConnectOptions::new(&db_url);
    options.sqlx_logging(false);
    let db = Database::connect(options).await?;

    if db.get_database_backend() == DbBackend::Sqlite {
        db.execute_unprepared("PRAGMA foreign_keys = ON;").await?;
    }

    match command.as_str() {
        "up" => {
            Migrator::up(&db, None).await?;
            println!("Migrations applied successfully.");
        }
        "down" => {
            Migrator::down(&db, Some(1)).await?;
            println!("Rolled back 1 migration.");
        }
        "fresh" => {
            Migrator::fresh(&db).await?;
            println!("Database refreshed cleanly.");
        }
        "refresh" => {
            Migrator::refresh(&db).await?;
            println!("Database rolled back and re-migrated.");
        }
        "status" => {
            let applied = Migrator::get_applied_migrations(&db).await?;
            let pending = Migrator::get_pending_migrations(&db).await?;
            println!("Applied migrations ({}):", applied.len());
            for m in applied {
                println!("  [x] {}", m.name());
            }
            println!("Pending migrations ({}):", pending.len());
            for m in pending {
                println!("  [ ] {}", m.name());
            }
        }
        other => {
            eprintln!("Unknown command: {other}. Use: up | down | status | fresh | refresh");
            std::process::exit(1);
        }
    }

    Ok(())
}
