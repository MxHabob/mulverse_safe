mod pty;

use pty::PtyManager;
use safe_app::correlation::{
    CorrelationRule, PcapUploadSummary, correlate_alerts, default_soc_rules, inspect_pcap_for_soc,
};
use safe_app::policy_engine::{HistoricalEvent, PolicyDocument, backtest_policy};
use safe_app::ports::license::LicenseRuntime;
use safe_app::publisher_audit::{InstalledSoftware, audit_software_inventory};
use safe_domain::entities::security::{NetworkDevice, ThreatSeverity, ZeekAlert};
use safe_infra::adapters::license_runtime::MulverseLicenseRuntime;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use tauri::Manager;

#[derive(Serialize)]
struct LocalSocStatus {
    os: &'static str,
    arch: &'static str,
    simulation_mode: bool,
    rules: Vec<CorrelationRule>,
}

#[derive(Serialize)]
struct TerminalExecResult {
    stdout: String,
    stderr: String,
    exit_code: i32,
    cwd: String,
}

#[tauri::command]
async fn run_terminal_command(
    cwd: Option<String>,
    command: String,
) -> Result<TerminalExecResult, String> {
    let base_dir = cwd
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_dir())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("/"));

    let trimmed = command.trim();
    if trimmed == "cd" || trimmed.starts_with("cd ") {
        let target = trimmed.strip_prefix("cd").unwrap_or("").trim();
        let next = if target.is_empty() || target == "~" {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| base_dir.clone())
        } else {
            base_dir.join(target)
        };
        if next.is_dir() {
            let resolved = std::fs::canonicalize(&next).unwrap_or(next);
            return Ok(TerminalExecResult {
                stdout: String::new(),
                stderr: String::new(),
                exit_code: 0,
                cwd: resolved.display().to_string(),
            });
        }
        return Ok(TerminalExecResult {
            stdout: String::new(),
            stderr: format!("cd: no such directory: {target}\n"),
            exit_code: 1,
            cwd: base_dir.display().to_string(),
        });
    }

    let exec_dir = base_dir.clone();
    let cmd_str = command.clone();
    let output = tokio::task::spawn_blocking(move || {
        #[cfg(target_os = "windows")]
        let out = std::process::Command::new("cmd")
            .args(["/C", &cmd_str])
            .current_dir(&exec_dir)
            .output();
        #[cfg(not(target_os = "windows"))]
        let out = std::process::Command::new("bash")
            .args(["-c", &cmd_str])
            .current_dir(&exec_dir)
            .output();
        out
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| e.to_string())?;

    Ok(TerminalExecResult {
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
        exit_code: output.status.code().unwrap_or(-1),
        cwd: base_dir.display().to_string(),
    })
}

struct LicenseRuntimeState(tokio::sync::OnceCell<std::sync::Arc<MulverseLicenseRuntime>>);

#[derive(Clone, Serialize)]
struct EmbeddedOrgServerInfo {
    url: String,
    lan_url: String,
    token: String,
}

struct EmbeddedOrgServerState(tokio::sync::OnceCell<EmbeddedOrgServerInfo>);

fn detect_lan_ipv4() -> Option<String> {
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:80").ok()?;
    let ip = sock.local_addr().ok()?.ip();
    if ip.is_ipv4() && !ip.is_loopback() {
        Some(ip.to_string())
    } else {
        None
    }
}

async fn ensure_embedded_org_server(
    app: &tauri::AppHandle,
    state: &EmbeddedOrgServerState,
) -> Result<EmbeddedOrgServerInfo, String> {
    state
        .0
        .get_or_try_init(|| async {
            let base_dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("mulverse-safe"))
                .join("org-data");
            let monitoring = safe_server::access::Monitoring::from_data_dir(&base_dir, None)
                .await
                .map_err(|e| e.to_string())?;
            let token = monitoring.console_token.clone().unwrap_or_default();

            let (listener, is_wildcard) = match tokio::net::TcpListener::bind("0.0.0.0:8019").await
            {
                Ok(l) => (l, true),
                Err(_) => (
                    tokio::net::TcpListener::bind("127.0.0.1:0")
                        .await
                        .map_err(|e| e.to_string())?,
                    false,
                ),
            };
            let port = listener.local_addr().map_err(|e| e.to_string())?.port();
            let local_url = format!("http://127.0.0.1:{port}");
            let lan_url = if is_wildcard {
                detect_lan_ipv4()
                    .map(|ip| format!("http://{ip}:{port}"))
                    .unwrap_or_else(|| local_url.clone())
            } else {
                local_url.clone()
            };

            tauri::async_runtime::spawn(async move {
                let _ = safe_server::serve_org_router(listener, Some(monitoring)).await;
            });

            Ok(EmbeddedOrgServerInfo {
                url: local_url,
                lan_url,
                token,
            })
        })
        .await
        .cloned()
}

#[tauri::command]
async fn get_embedded_org_server_info(
    app: tauri::AppHandle,
    state: tauri::State<'_, EmbeddedOrgServerState>,
) -> Result<EmbeddedOrgServerInfo, String> {
    ensure_embedded_org_server(&app, &state).await
}

fn license_summary_json(runtime: &MulverseLicenseRuntime) -> serde_json::Value {
    let dto = runtime.current_state_dto();
    let state_str = format!("{:?}", dto.state);
    let operational = matches!(
        state_str.as_str(),
        "Active" | "Trial" | "Grace" | "Expiring" | "OfflineGrace"
    );
    serde_json::json!({
        "state": state_str,
        "installation_id": runtime.installation_id(),
        "plan_code": dto.plan_name,
        "valid_until": dto.valid_until.map(|d| d.to_rfc3339()),
        "days_until_expiry": dto.days_until_expiry,
        "is_trial": state_str.contains("Trial"),
        "is_operational": operational,
        "is_configured": true,
        "trial_days_remaining": dto.trial_days_remaining,
        "enabled_features": dto.enabled_features,
        "limits": dto.limits,
    })
}

#[derive(serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct TrialProfileInput {
    organization_id: Option<String>,
    organization_name: Option<String>,
    organization_name_ar: Option<String>,
    institution_type: Option<String>,
    organization_size: Option<String>,
    country_code: Option<String>,
    country_name: Option<String>,
    region_name: Option<String>,
    city: Option<String>,
    admin_name: Option<String>,
    admin_email: Option<String>,
    admin_phone: Option<String>,
}

fn slugify_org(name: &str, fallback_id: uuid::Uuid) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches('-');
    if trimmed.is_empty() {
        fallback_id.to_string()
    } else {
        trimmed.to_string()
    }
}

fn build_trial_profile(
    input: TrialProfileInput,
) -> safe_domain::entities::license::TrialOrganizationProfile {
    let org_id = input
        .organization_id
        .as_deref()
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .unwrap_or_else(uuid::Uuid::new_v4);
    let name = input
        .organization_name
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Workspace".to_string());
    let slug = slugify_org(&name, org_id);
    safe_domain::entities::license::TrialOrganizationProfile {
        id: org_id,
        name,
        name_ar: input.organization_name_ar.filter(|s| !s.trim().is_empty()),
        slug,
        institution_type: input
            .institution_type
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "enterprise".to_string()),
        organization_size: input.organization_size.filter(|s| !s.trim().is_empty()),
        educational_track: None,
        country_code: input.country_code.filter(|s| !s.trim().is_empty()),
        country_name: input.country_name.filter(|s| !s.trim().is_empty()),
        region_name: input.region_name.filter(|s| !s.trim().is_empty()),
        city: input.city.filter(|s| !s.trim().is_empty()),
        admin_name: input.admin_name.filter(|s| !s.trim().is_empty()),
        admin_email: input.admin_email.filter(|s| !s.trim().is_empty()),
        admin_phone: input.admin_phone.filter(|s| !s.trim().is_empty()),
    }
}

async fn open_license_runtime(
    app: &tauri::AppHandle,
) -> Result<std::sync::Arc<MulverseLicenseRuntime>, String> {
    let holder = app.state::<LicenseRuntimeState>();
    let runtime = holder
        .0
        .get_or_try_init(|| async {
            let data_dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
            let _ = std::fs::create_dir_all(&data_dir);
            let mulverse_url = std::env::var("MULVERSE_API_URL")
                .unwrap_or_else(|_| "https://api.mulverse.com".to_string());
            let rt = std::sync::Arc::new(MulverseLicenseRuntime::new(
                &data_dir,
                env!("CARGO_PKG_VERSION"),
                Some(&mulverse_url),
            )?);
            let _ = rt.initialize().await;
            if matches!(
                rt.current_state_dto().state,
                safe_domain::entities::license::LicenseState::Unavailable
            ) {
                let _ = rt
                    .start_trial(build_trial_profile(TrialProfileInput::default()))
                    .await;
            }
            Ok::<_, String>(rt)
        })
        .await?;
    Ok(std::sync::Arc::clone(runtime))
}

#[tauri::command]
async fn get_license_summary(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let runtime = open_license_runtime(&app).await?;
    Ok(license_summary_json(&runtime))
}

#[tauri::command]
async fn activate_license_key(
    app: tauri::AppHandle,
    product_key: String,
    organization_id: Option<String>,
    profile: Option<TrialProfileInput>,
) -> Result<serde_json::Value, String> {
    let runtime = open_license_runtime(&app).await?;
    let trimmed_key = product_key.trim();
    let org_id = organization_id
        .as_deref()
        .or_else(|| profile.as_ref().and_then(|p| p.organization_id.as_deref()))
        .and_then(|s| uuid::Uuid::parse_str(s).ok())
        .unwrap_or_else(uuid::Uuid::new_v4);
    match runtime.activate_product_key(trimmed_key, org_id).await {
        Ok(_) => {}
        Err(safe_domain::errors::DomainError::LicenseKeyRequiresClaim) => {
            let mut trial_profile = build_trial_profile(profile.unwrap_or_default());
            trial_profile.id = org_id;
            runtime
                .redeem_product_key(trimmed_key, trial_profile)
                .await
                .map_err(|e| e.to_string())?;
        }
        Err(e) => return Err(e.to_string()),
    }
    Ok(license_summary_json(&runtime))
}

#[tauri::command]
async fn start_license_trial(
    app: tauri::AppHandle,
    profile: Option<TrialProfileInput>,
) -> Result<serde_json::Value, String> {
    let runtime = open_license_runtime(&app).await?;
    let trial_profile = build_trial_profile(profile.unwrap_or_default());
    runtime
        .start_trial(trial_profile)
        .await
        .map_err(|e| e.to_string())?;
    Ok(license_summary_json(&runtime))
}

#[tauri::command]
async fn refresh_license(
    app: tauri::AppHandle,
    organization_id: Option<String>,
) -> Result<serde_json::Value, String> {
    let runtime = open_license_runtime(&app).await?;
    let org_id = organization_id
        .as_deref()
        .and_then(|s| uuid::Uuid::parse_str(s).ok());
    runtime.refresh(org_id).await.map_err(|e| e.to_string())?;
    Ok(license_summary_json(&runtime))
}

#[tauri::command]
async fn deactivate_license(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let runtime = open_license_runtime(&app).await?;
    runtime.deactivate().await.map_err(|e| e.to_string())?;
    Ok(license_summary_json(&runtime))
}

fn build_local_listener_alerts() -> Vec<ZeekAlert> {
    let now = chrono::Utc::now();
    let mut alerts = Vec::new();
    for line in list_local_listeners().into_iter().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 5 {
            continue;
        }
        let proto = parts[0].to_lowercase();
        let local_addr = parts[4];
        let exposed = local_addr.starts_with("0.0.0.0:")
            || local_addr.starts_with("*:")
            || local_addr.starts_with("[::]:");
        if !exposed {
            continue;
        }
        let port = local_addr
            .rsplit(':')
            .next()
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(0);
        alerts.push(ZeekAlert {
            id: uuid::Uuid::new_v4(),
            uid: format!("local-{proto}-{port}"),
            protocol: proto.clone(),
            source_ip: "0.0.0.0".into(),
            destination_ip: "127.0.0.1".into(),
            destination_port: port,
            signature: format!("Exposed local listener on {local_addr}"),
            severity: if matches!(port, 22 | 23 | 445 | 3389 | 4444) {
                ThreatSeverity::High
            } else {
                ThreatSeverity::Low
            },
            detected_at: now,
        });
    }
    alerts
}

#[tauri::command]
fn get_local_soc_snapshot() -> serde_json::Value {
    let now = chrono::Utc::now();
    let hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_else(|_| "local-host".into());
    let alerts = build_local_listener_alerts();
    let rules = default_soc_rules();
    let incidents = correlate_alerts(&alerts, &rules);
    let device = NetworkDevice {
        id: uuid::Uuid::nil(),
        hostname,
        ip_address: "127.0.0.1".into(),
        mac_address: "local".into(),
        os_fingerprint: Some(format!(
            "{}/{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )),
        risk_score: (alerts.len().min(10) * 10) as u8,
        last_seen_at: now,
    };
    serde_json::json!({
        "devices": [device],
        "alerts": alerts,
        "incidents": incidents,
        "sessions": [],
        "posture": {
            "engines": ["local-sensor", "pcap", "zeek", "suricata"],
            "active_rule_count": rules.iter().filter(|r| r.enabled).count(),
            "simulation_mode": true,
            "devices_count": 1,
            "alerts_count": alerts.len(),
            "open_incidents_count": incidents.len(),
            "contained_incidents_count": 0,
            "pcap_sessions_count": 0,
        }
    })
}

#[tauri::command]
fn run_local_compliance_audit() -> serde_json::Value {
    let software: Vec<InstalledSoftware> = list_installed_software()
        .into_iter()
        .filter_map(|v| serde_json::from_value(v).ok())
        .collect();
    let report = audit_software_inventory(&software, &HashMap::new());
    serde_json::to_value(report).unwrap_or_default()
}

#[tauri::command]
fn run_local_backtest(policy_json: String) -> Result<serde_json::Value, String> {
    let policy: PolicyDocument =
        serde_json::from_str(&policy_json).map_err(|e| format!("Invalid policy JSON: {e}"))?;
    let events: Vec<HistoricalEvent> = build_local_listener_alerts()
        .into_iter()
        .map(|a| HistoricalEvent {
            id: a.id.to_string(),
            features: BTreeMap::from([
                ("protocol".into(), serde_json::json!(a.protocol)),
                ("source_ip".into(), serde_json::json!(a.source_ip)),
                ("destination_ip".into(), serde_json::json!(a.destination_ip)),
                (
                    "destination_port".into(),
                    serde_json::json!(a.destination_port),
                ),
                ("severity".into(), serde_json::json!(a.severity)),
            ]),
            confirmed_malicious: None,
        })
        .collect();
    let summary = backtest_policy(&policy, &events);
    serde_json::to_value(summary).map_err(|e| e.to_string())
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

#[tauri::command]
fn pty_spawn(
    app: tauri::AppHandle,
    state: tauri::State<'_, PtyManager>,
    rows: u16,
    cols: u16,
) -> Result<u32, String> {
    state.spawn(app, rows, cols)
}

#[tauri::command]
fn pty_write(state: tauri::State<'_, PtyManager>, id: u32, data: String) -> Result<(), String> {
    state.write(id, &data)
}

#[tauri::command]
fn pty_resize(
    state: tauri::State<'_, PtyManager>,
    id: u32,
    rows: u16,
    cols: u16,
) -> Result<(), String> {
    state.resize(id, rows, cols)
}

#[tauri::command]
fn pty_close(state: tauri::State<'_, PtyManager>, id: u32) {
    state.close(id);
}

#[tauri::command]
fn list_installed_software() -> Vec<serde_json::Value> {
    #[cfg(target_os = "linux")]
    let out = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Package}\t${Version}\n"])
        .output();
    #[cfg(target_os = "macos")]
    let out = std::process::Command::new("ls")
        .args(["-1", "/Applications"])
        .output();
    #[cfg(target_os = "windows")]
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", "Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Select-Object DisplayName, DisplayVersion | ConvertTo-Json"])
        .output();

    let mut items = Vec::new();
    if let Ok(res) = out
        && res.status.success()
    {
        for line in String::from_utf8_lossy(&res.stdout).lines().take(100) {
            let mut parts = line.split('\t');
            let name = parts.next().unwrap_or("").trim();
            let version = parts.next().unwrap_or("unknown").trim();
            if name.is_empty() {
                continue;
            }
            items.push(serde_json::json!({
                "name": name,
                "package_id": name,
                "version": version,
                "publisher": serde_json::Value::Null,
                "cert_sha256": serde_json::Value::Null,
                "permissions": []
            }));
        }
    }
    items
}

#[tauri::command]
fn get_app_release_info() -> serde_json::Value {
    let notes = serde_json::from_str::<serde_json::Value>(include_str!("../release-notes.json"))
        .unwrap_or(serde_json::Value::Null);
    serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "notes": notes
    })
}

#[tauri::command]
fn save_text_file(path: String, content: String) -> Result<(), String> {
    std::fs::write(&path, content).map_err(|e| format!("Failed to write file: {e}"))
}

fn write_replacing_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    if path.exists() {
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = std::fs::set_permissions(path, perms);
            }
        }
        let _ = std::fs::remove_file(path);
    }
    std::fs::write(path, contents)
}

#[tauri::command]
async fn prepare_agent_bundle(
    dest_dir: String,
    manifest_url: String,
    target_os: String,
    config_json: String,
    launcher_script: String,
    launcher_name: String,
) -> Result<serde_json::Value, String> {
    let asset_suffix = match target_os.as_str() {
        "windows-x86_64" => "windows-x86_64.zip",
        "macos-aarch64" => "macos-aarch64.tar.gz",
        _ => "linux-x86_64.tar.gz",
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let manifest: serde_json::Value = client
        .get(&manifest_url)
        .send()
        .await
        .map_err(|e| format!("Failed to fetch agent manifest: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Manifest server error: {e}"))?
        .json()
        .await
        .map_err(|e| format!("Invalid manifest JSON: {e}"))?;

    let platform_key = match target_os.as_str() {
        "windows-x86_64" => "windows-x86_64",
        "macos-aarch64" => "darwin-aarch64",
        _ => "linux-x86_64",
    };

    let download_url = manifest
        .get("platforms")
        .and_then(|p| p.get(platform_key))
        .and_then(|entry| entry.get("url"))
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .or_else(|| {
            manifest
                .get("artifacts")
                .and_then(|v| v.as_array())
                .and_then(|arr| {
                    arr.iter().find_map(|item| {
                        let name = item.get("file_name").and_then(|v| v.as_str())?;
                        if name.ends_with(asset_suffix) {
                            item.get("download_url")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                })
        })
        .ok_or_else(|| format!("No agent binary found for {target_os} in manifest."))?;

    let bytes = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| format!("Failed to download agent binary: {e}"))?
        .error_for_status()
        .map_err(|e| format!("Download failed: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("Failed reading download stream: {e}"))?;

    let bundle_dir =
        std::path::PathBuf::from(&dest_dir).join(format!("mulverse-safe-agent-{target_os}"));
    std::fs::create_dir_all(&bundle_dir)
        .map_err(|e| format!("Failed to create bundle folder: {e}"))?;

    let archive_path = bundle_dir.join(asset_suffix);
    std::fs::write(&archive_path, &bytes).map_err(|e| format!("Failed to write archive: {e}"))?;

    let extract_ok = if asset_suffix.ends_with(".tar.gz") {
        std::process::Command::new("tar")
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&bundle_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else if cfg!(windows) {
        std::process::Command::new("tar")
            .arg("-xf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&bundle_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    } else {
        std::process::Command::new("unzip")
            .arg("-o")
            .arg(&archive_path)
            .arg("-d")
            .arg(&bundle_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    let _ = std::fs::remove_file(&archive_path);
    if !extract_ok {
        return Err("Downloaded archive could not be extracted on this OS.".to_string());
    }

    let mut cfg_val: serde_json::Value = serde_json::from_str(&config_json)
        .map_err(|e| format!("Invalid agent config JSON: {e}"))?;
    let resolved_ip = cfg_val
        .get("api_url")
        .and_then(|v| v.as_str())
        .and_then(|raw| reqwest::Url::parse(raw).ok())
        .and_then(|u| {
            let host = u.host_str()?;
            let port = u.port_or_known_default().unwrap_or(443);
            use std::net::ToSocketAddrs;
            (host, port)
                .to_socket_addrs()
                .ok()?
                .find(|a| !a.ip().is_loopback())
                .map(|a| a.ip().to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    if let Some(obj) = cfg_val.as_object_mut() {
        if obj
            .get("management_ip")
            .and_then(|v| v.as_str())
            .is_none_or(|s| s == "__AUTO_MGMT_IP__" || s == "127.0.0.1")
        {
            obj.insert(
                "management_ip".to_string(),
                serde_json::Value::String(resolved_ip),
            );
        }
    }
    let resolved_cfg = serde_json::to_string_pretty(&cfg_val)
        .map_err(|e| format!("Failed to serialize agent.json: {e}"))?;
    let cfg_path = bundle_dir.join("agent.json");
    write_replacing_file(&cfg_path, resolved_cfg.as_bytes())
        .map_err(|e| format!("Failed to write agent.json: {e}"))?;

    let launcher_path = bundle_dir.join(&launcher_name);
    write_replacing_file(&launcher_path, launcher_script.as_bytes())
        .map_err(|e| format!("Failed to write launcher: {e}"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cfg_path, std::fs::Permissions::from_mode(0o600));
        for bin_name in ["safe-agent", launcher_name.as_str()] {
            let p = bundle_dir.join(bin_name);
            if p.exists() {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755));
            }
        }
    }

    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    let out_str = bundle_dir.to_string_lossy().to_string();
    Ok(serde_json::json!({
        "path": out_str,
        "version": version,
        "target_os": target_os,
    }))
}

#[tauri::command]
async fn check_desktop_update(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app
        .updater()
        .map_err(|e| format!("Updater unavailable: {e}"))?;
    match updater.check().await {
        Ok(Some(update)) => Ok(serde_json::json!({
            "available": true,
            "version": update.version,
            "notes": update.body.unwrap_or_default(),
        })),
        Ok(None) => Ok(serde_json::json!({
            "available": false,
            "version": serde_json::Value::Null,
            "notes": serde_json::Value::Null,
        })),
        Err(err) => Err(format!("Update check failed: {err}")),
    }
}

#[tauri::command]
async fn install_desktop_update(app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app
        .updater()
        .map_err(|e| format!("Updater unavailable: {e}"))?;
    let update = updater
        .check()
        .await
        .map_err(|e| format!("Update check failed: {e}"))?;
    let Some(update) = update else {
        return Ok(());
    };
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| format!("Update install failed: {e}"))?;
    app.restart();
}

#[tauri::command]
fn send_desktop_notification(
    app: tauri::AppHandle,
    title: String,
    body: String,
) -> Result<(), String> {
    use tauri_plugin_notification::NotificationExt;
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .map_err(|e| format!("Notification error: {e}"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .manage(PtyManager::default())
        .manage(LicenseRuntimeState(tokio::sync::OnceCell::new()))
        .manage(EmbeddedOrgServerState(tokio::sync::OnceCell::new()))
        .setup(|app| {
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let state = handle.state::<EmbeddedOrgServerState>();
                let _ = ensure_embedded_org_server(&handle, &state).await;
            });
            Ok(())
        });

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        use tauri::Manager;
        if let Some(window) = app.get_webview_window("main") {
            let _ = window.show();
            let _ = window.set_focus();
        }
    }));

    builder
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .invoke_handler(tauri::generate_handler![
            get_license_summary,
            activate_license_key,
            start_license_trial,
            refresh_license,
            deactivate_license,
            get_app_release_info,
            check_desktop_update,
            install_desktop_update,
            save_text_file,
            prepare_agent_bundle,
            get_embedded_org_server_info,
            send_desktop_notification,
            get_local_soc_status,
            get_local_soc_snapshot,
            run_local_compliance_audit,
            run_local_backtest,
            import_pcap_file,
            list_local_listeners,
            list_installed_software,
            run_terminal_command,
            pty_spawn,
            pty_write,
            pty_resize,
            pty_close
        ])
        .run(tauri::generate_context!())
        .expect("error while running Mulverse Safe desktop application");
}
