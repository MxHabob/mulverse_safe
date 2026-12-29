use safe_app::ports::license::LicenseRuntime;
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub monitor: crate::access::Monitor,
    pub license: Arc<dyn LicenseRuntime>,
}

impl AppState {
    pub async fn from_env() -> Self {
        let data_dir = std::env::var("SAFE_DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"));
        let _ = std::fs::create_dir_all(&data_dir);

        let mulverse_url = std::env::var("MULVERSE_API_URL")
            .unwrap_or_else(|_| "https://api.mulverse.com".to_string());

        let runtime = Arc::new(
            MulverseLicenseRuntime::new(&data_dir, env!("CARGO_PKG_VERSION"), Some(&mulverse_url))
                .expect("Failed to initialize MulverseLicenseRuntime"),
        );
        if let Err(err) = runtime.initialize().await {
            tracing::warn!("License runtime initialization warning: {err}");
        }

        Self {
            license: runtime,
            monitor: crate::access::Monitoring::from_env().await,
        }
    }
}
