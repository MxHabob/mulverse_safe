use safe_app::ports::license::LicenseRuntime;
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use tauri::Manager;

#[tauri::command]
async fn get_license_summary(
    app: tauri::AppHandle,
) -> Result<serde_json::Value, String> {
    let data_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| e.to_string())?;
    let _ = std::fs::create_dir_all(&data_dir);
    let mulverse_url = std::env::var("MULVERSE_API_URL")
        .unwrap_or_else(|_| "https://api.mulverse.com".to_string());
    let runtime = MulverseLicenseRuntime::new(
        &data_dir,
        env!("CARGO_PKG_VERSION"),
        Some(&mulverse_url),
    )?;
    let _ = runtime.initialize().await;
    let dto = runtime.current_state_dto();
    Ok(serde_json::json!({
        "state": format!("{:?}", dto.state),
        "installation_id": runtime.installation_id(),
        "plan_code": dto.plan_code,
    }))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .invoke_handler(tauri::generate_handler![get_license_summary])
        .run(tauri::generate_context!())
        .expect("error while running Mulverse Safe desktop application");
}
