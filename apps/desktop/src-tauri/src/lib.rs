use safe_app::correlation::{
    CorrelationRule, PcapUploadSummary, default_soc_rules, inspect_pcap_for_soc,
};
use safe_app::ports::license::LicenseRuntime;
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use serde::Serialize;
use tauri::Manager;

#[derive(Serialize)]
struct LocalSocStatus {
    os: &'static str,
    arch: &'static str,
    simulation_mode: bool,
    rules: Vec<CorrelationRule>,
}

#[tauri::command]
async fn get_license_summary(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
    let _ = std::fs::create_dir_all(&data_dir);
    let mulverse_url = std::env::var("MULVERSE_API_URL")
        .unwrap_or_else(|_| "https://api.mulverse.com".to_string());
    let runtime =
        MulverseLicenseRuntime::new(&data_dir, env!("CARGO_PKG_VERSION"), Some(&mulverse_url))?;
    let _ = runtime.initialize().await;
    let dto = runtime.current_state_dto();
    Ok(serde_json::json!({
        "state": format!("{:?}", dto.state),
        "installation_id": runtime.installation_id(),
        "plan_code": dto.plan_name,
    }))
}

#[tauri::command]
fn get_local_soc_status() -> LocalSocStatus {
    LocalSocStatus {
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        simulation_mode: true,
        rules: default_soc_rules(),
    }
}

#[tauri::command]
fn import_pcap_file(path: String) -> Result<PcapUploadSummary, String> {
    let meta = std::fs::metadata(&path).map_err(|e| e.to_string())?;
    if meta.len() > 16 * 1024 * 1024 {
        return Err("PCAP file exceeds 16 MB local inspection limit".to_string());
    }
    let bytes = std::fs::read(&path).map_err(|e| e.to_string())?;
    inspect_pcap_for_soc(&bytes, "local-file", &default_soc_rules()).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_local_listeners() -> Vec<String> {
    #[cfg(target_os = "linux")]
    let out = std::process::Command::new("ss").args(["-tuln"]).output();
    #[cfg(not(target_os = "linux"))]
    let out = std::process::Command::new("netstat").args(["-an"]).output();

    match out {
        Ok(res) if res.status.success() => String::from_utf8_lossy(&res.stdout)
            .lines()
            .take(80)
            .map(ToString::to_string)
            .collect(),
        _ => Vec::new(),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![
            get_license_summary,
            get_local_soc_status,
            import_pcap_file,
            list_local_listeners
        ])
        .run(tauri::generate_context!())
        .expect("error while running Mulverse Safe desktop application");
}
