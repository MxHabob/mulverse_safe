use clap::{Parser, Subcommand};
use safe_app::ports::license::LicenseRuntime;
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Parser)]
#[command(name = "safe", about = "Mulverse Safe CLI Administration Tool")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize local data directory and license runtime
    Init,
    /// Show current license status and installation ID
    LicenseStatus,
    /// Activate a Mulverse product key
    Activate {
        product_key: String,
        #[arg(long)]
        org_id: Option<Uuid>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let data_dir = std::env::var("SAFE_DATA_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"));
    let _ = std::fs::create_dir_all(&data_dir);
    let mulverse_url = std::env::var("MULVERSE_API_URL")
        .unwrap_or_else(|_| "https://api.mulverse.com".to_string());

    let runtime =
        MulverseLicenseRuntime::new(&data_dir, env!("CARGO_PKG_VERSION"), Some(&mulverse_url))
            .expect("Failed to initialize license runtime");
    let _ = runtime.initialize().await;

    match cli.command {
        Commands::Init => {
            println!(
                "Initialized Mulverse Safe. Installation ID: {}",
                runtime.installation_id()
            );
        }
        Commands::LicenseStatus => {
            let dto = runtime.current_state_dto();
            println!("Installation ID: {}", runtime.installation_id());
            println!("State: {:?}", dto.state);
            println!("Plan: {:?}", dto.plan_name);
        }
        Commands::Activate {
            product_key,
            org_id,
        } => {
            let org = org_id.unwrap_or_else(Uuid::new_v4);
            match runtime.activate_product_key(&product_key, org).await {
                Ok(_) => println!("License activated successfully."),
                Err(err) => eprintln!("Activation failed: {err}"),
            }
        }
    }
}
