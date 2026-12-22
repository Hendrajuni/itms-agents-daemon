use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DEFAULT_AGENT_TOML_PATH: &str = r"C:\ProgramData\ITMS\agent.toml";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub device: DeviceConfig,
    pub tracker: TrackerConfig,
    pub storage: StorageConfig,
    pub logging: LoggingConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub updater: UpdaterConfig,
    #[serde(default)]
    pub security: SecurityConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityConfig {
    /// Hash password Admin IT untuk `itms-agent-control.exe` (format `sha256-iter$...` atau `sha256$...`)
    #[serde(default)]
    pub admin_password_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_enforce_browser_policy")]
    pub enforce_browser_policy: bool,
    #[serde(default = "default_block_incognito")]
    pub block_incognito: bool,
    #[serde(default = "default_block_guest_mode")]
    pub block_guest_mode: bool,
    #[serde(default = "default_block_delete_history")]
    pub block_delete_history: bool,
    #[serde(default = "default_block_dns_over_https")]
    pub block_dns_over_https: bool,
    #[serde(default = "default_browser_history_interval")]
    pub browser_history_interval_secs: u64,
    #[serde(default = "default_block_browser_extensions")]
    pub block_browser_extensions: bool,
    #[serde(default = "default_enforce_user_lockdown")]
    pub enforce_user_lockdown: bool,
    #[serde(default = "default_blocked_portable_exes")]
    pub blocked_portable_exes: Vec<String>,
    #[serde(default = "default_windows_update_mode")]
    pub windows_update_mode: String,
    #[serde(default = "default_block_driver_updates")]
    pub block_driver_updates: bool,
}

impl PolicyConfig {
    /// Mengembalikan salinan `PolicyConfig` dengan `windows_update_mode` ternormalisasi
    /// (`"default"` | `"managed_manual"` | `"full_block"`) agar perbandingan & persistensi selalu konsisten.
    pub fn normalized(&self) -> Self {
        let mut cloned = self.clone();
        cloned.windows_update_mode =
            normalize_windows_update_mode(&self.windows_update_mode).to_string();
        cloned
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            enforce_browser_policy: default_enforce_browser_policy(),
            block_incognito: default_block_incognito(),
            block_guest_mode: default_block_guest_mode(),
            block_delete_history: default_block_delete_history(),
            block_dns_over_https: default_block_dns_over_https(),
            browser_history_interval_secs: default_browser_history_interval(),
            block_browser_extensions: default_block_browser_extensions(),
            enforce_user_lockdown: default_enforce_user_lockdown(),
            blocked_portable_exes: default_blocked_portable_exes(),
            windows_update_mode: default_windows_update_mode(),
            block_driver_updates: default_block_driver_updates(),
        }
    }
}

/// Normalisasi nilai `windows_update_mode` ke salah satu nilai valid:
/// `"default"`, `"managed_manual"`, atau `"full_block"`.
/// Nilai kosong atau tidak dikenali akan fallback aman ke `"default"`.
pub fn normalize_windows_update_mode(mode: &str) -> &'static str {
    match mode.trim().to_ascii_lowercase().as_str() {
        "managed_manual" => "managed_manual",
        "full_block" => "full_block",
        _ => "default",
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdaterConfig {
    #[serde(default = "default_updater_enabled")]
    pub enabled: bool,
    #[serde(default = "default_updater_interval")]
    pub check_interval_secs: u64,
}

impl Default for UpdaterConfig {
    fn default() -> Self {
        Self {
            enabled: default_updater_enabled(),
            check_interval_secs: default_updater_interval(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceConfig {
    pub override_ip: Option<String>,
    pub override_mac: Option<String>,
    pub override_hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub url: String,
    pub agent_key: String,
    #[serde(default)]
    pub logs_url: Option<String>,
    #[serde(default = "default_flusher_interval")]
    pub flusher_interval_secs: u64,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_timeout")]
    pub request_timeout_secs: u64,
}

impl ServerConfig {
    pub fn get_logs_url(&self) -> String {
        if let Some(ref l_url) = self.logs_url {
            return l_url.clone();
        }
        if self.url.contains("/network/api/telemetry/push/") {
            self.url.replace("/network/api/telemetry/push/", "/network/api/logs/ingest/")
        } else if self.url.ends_with('/') {
            format!("{}network/api/logs/ingest/", self.url)
        } else {
            format!("{}/network/api/logs/ingest/", self.url)
        }
    }

    pub fn get_latest_release_url(&self) -> String {
        if self.url.contains("/network/api/telemetry/push/") {
            self.url.replace(
                "/network/api/telemetry/push/",
                "/network/api/agent/latest-release/",
            )
        } else if self.url.ends_with('/') {
            format!("{}network/api/agent/latest-release/", self.url)
        } else {
            format!("{}/network/api/agent/latest-release/", self.url)
        }
    }

    pub fn get_call_it_url(&self) -> String {
        if self.url.contains("/network/api/telemetry/push/") {
            self.url.replace(
                "/network/api/telemetry/push/",
                "/network/api/agent/call-it/",
            )
        } else if self.url.ends_with('/') {
            format!("{}network/api/agent/call-it/", self.url)
        } else {
            format!("{}/network/api/agent/call-it/", self.url)
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrackerConfig {
    #[serde(default = "default_window_sampling")]
    pub window_sampling_secs: u64,
    #[serde(default = "default_idle_threshold")]
    pub idle_threshold_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    #[serde(default = "default_db_path")]
    pub db_path: String,
    #[serde(default = "default_max_db_size")]
    pub max_db_size_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    #[serde(default = "default_log_level")]
    pub level: String,
}

fn default_flusher_interval() -> u64 { 60 }
fn default_batch_size() -> usize { 100 }
fn default_timeout() -> u64 { 15 }
fn default_window_sampling() -> u64 { 3 }
fn default_idle_threshold() -> u64 { 300 }
fn default_db_path() -> String { "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db".to_string() }
fn default_max_db_size() -> u64 { 50 }
fn default_log_level() -> String { "info".to_string() }
fn default_enforce_browser_policy() -> bool { true }
fn default_block_incognito() -> bool { true }
fn default_block_guest_mode() -> bool { true }
fn default_block_delete_history() -> bool { true }
fn default_block_dns_over_https() -> bool { true }
fn default_browser_history_interval() -> u64 { 120 }
fn default_block_browser_extensions() -> bool { true }
fn default_enforce_user_lockdown() -> bool { false }
fn default_blocked_portable_exes() -> Vec<String> {
    vec![
        "powershell.exe".to_string(),
        "powershell_ise.exe".to_string(),
        "pwsh.exe".to_string(),
        "opera.exe".to_string(),
        "brave.exe".to_string(),
        "tor.exe".to_string(),
    ]
}
fn default_windows_update_mode() -> String { "default".to_string() }
fn default_block_driver_updates() -> bool { false }
fn default_updater_enabled() -> bool { true }
fn default_updater_interval() -> u64 { 3600 }

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                url: "https://itms.domain.com/network/api/telemetry/push/".to_string(),
                agent_key: "sec-agent-token-xyz-123".to_string(),
                logs_url: None,
                flusher_interval_secs: default_flusher_interval(),
                batch_size: default_batch_size(),
                request_timeout_secs: default_timeout(),
            },
            device: DeviceConfig::default(),
            tracker: TrackerConfig {
                window_sampling_secs: default_window_sampling(),
                idle_threshold_secs: default_idle_threshold(),
            },
            storage: StorageConfig {
                db_path: default_db_path(),
                max_db_size_mb: default_max_db_size(),
            },
            logging: LoggingConfig {
                level: default_log_level(),
            },
            policy: PolicyConfig::default(),
            updater: UpdaterConfig::default(),
            security: SecurityConfig::default(),
        }
    }
}

impl AgentConfig {
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let config: AgentConfig = toml::from_str(&content)?;
        Ok(config)
    }

    pub fn load_or_default() -> Self {
        Self::load_with_path().0
    }

    /// Memuat `AgentConfig` sekaligus mengembalikan path file `agent.toml` yang aktif
    /// (untuk keperluan Offline Policy Persistence / atomic write-back).
    /// Jika belum ada file yang ditemukan, fallback path ke `C:\ProgramData\ITMS\agent.toml`.
    pub fn load_with_path() -> (Self, PathBuf) {
        // Cek path konfigurasi berurutan:
        // 1. Direktori yang sama atau subfolder 'config' di sebelah binary (.exe)
        // 2. Relative path 'config/agent.toml'
        // 3. %PROGRAMDATA%\ITMS\agent.toml
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(parent) = exe_path.parent() {
                let exe_config = parent.join("config").join("agent.toml");
                if exe_config.exists() {
                    if let Ok(cfg) = Self::load_from_file(&exe_config) {
                        return (cfg, exe_config);
                    }
                }
                let direct_config = parent.join("agent.toml");
                if direct_config.exists() {
                    if let Ok(cfg) = Self::load_from_file(&direct_config) {
                        return (cfg, direct_config);
                    }
                }
            }
        }

        let local_cfg = PathBuf::from("config/agent.toml");
        if local_cfg.exists() {
            if let Ok(cfg) = Self::load_from_file(&local_cfg) {
                return (cfg, local_cfg);
            }
        }

        let progdata_cfg = PathBuf::from(DEFAULT_AGENT_TOML_PATH);
        if progdata_cfg.exists() {
            if let Ok(cfg) = Self::load_from_file(&progdata_cfg) {
                return (cfg, progdata_cfg);
            }
        }

        (Self::default(), progdata_cfg)
    }
}

/// Memperbarui section `[policy]` pada string TOML menggunakan `toml_edit::DocumentMut`
/// dengan preservasi 100% seluruh section lain (`[server]`, `[agent]`, `[eventlog]`, komentar, dsb.).
pub fn update_policy_section_in_toml_str(
    existing_toml: &str,
    policy: &PolicyConfig,
) -> Result<String, toml_edit::TomlError> {
    let mut doc = existing_toml.parse::<toml_edit::DocumentMut>()?;
    if !doc.contains_key("policy") || !doc["policy"].is_table() {
        doc["policy"] = toml_edit::table();
    }

    let policy_table = doc["policy"]
        .as_table_mut()
        .expect("[policy] harus berupa TOML table");

    let normalized_mode = normalize_windows_update_mode(&policy.windows_update_mode);

    policy_table["enforce_browser_policy"] = toml_edit::value(policy.enforce_browser_policy);
    policy_table["block_incognito"] = toml_edit::value(policy.block_incognito);
    policy_table["block_guest_mode"] = toml_edit::value(policy.block_guest_mode);
    policy_table["block_delete_history"] = toml_edit::value(policy.block_delete_history);
    policy_table["block_dns_over_https"] = toml_edit::value(policy.block_dns_over_https);
    policy_table["block_browser_extensions"] = toml_edit::value(policy.block_browser_extensions);
    policy_table["browser_history_interval_secs"] =
        toml_edit::value(policy.browser_history_interval_secs as i64);
    policy_table["enforce_user_lockdown"] = toml_edit::value(policy.enforce_user_lockdown);

    let mut exe_arr = toml_edit::Array::new();
    for exe in &policy.blocked_portable_exes {
        exe_arr.push(exe.as_str());
    }
    policy_table["blocked_portable_exes"] = toml_edit::value(exe_arr);
    policy_table["windows_update_mode"] = toml_edit::value(normalized_mode);
    policy_table["block_driver_updates"] = toml_edit::value(policy.block_driver_updates);

    Ok(doc.to_string())
}

/// Melakukan atomic write-back section `[policy]` ke file `agent.toml` (temp file + `sync_all` + `rename`)
/// agar kebijakan dari server ITMS tetap persisten saat PC reboot tanpa internet.
pub fn persist_policy_to_toml<P: AsRef<Path>>(
    path: P,
    policy: &PolicyConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    let target_path = path.as_ref();
    let existing = if target_path.exists() {
        std::fs::read_to_string(target_path)?
    } else {
        String::new()
    };

    let updated_content = update_policy_section_in_toml_str(&existing, policy)?;

    if let Some(parent) = target_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let file_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("agent.toml");
    let tmp_name = format!("{}.tmp.{}", file_name, std::process::id());
    let tmp_path = match target_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    };

    {
        let mut tmp_file = std::fs::File::create(&tmp_path)?;
        tmp_file.write_all(updated_content.as_bytes())?;
        tmp_file.sync_all()?;
    }

    if let Err(e) = std::fs::rename(&tmp_path, target_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.into());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_policy_config_backward_compatibility_and_defaults() {
        let old_toml = r#"
[server]
url = "https://itms.domain.com/network/api/telemetry/push/"
agent_key = "key-123"

[tracker]
window_sampling_secs = 3

[storage]
db_path = "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db"

[logging]
level = "info"

[policy]
enforce_browser_policy = true
browser_history_interval_secs = 120
"#;
        let parsed: AgentConfig = toml::from_str(old_toml).expect("agent.toml lama wajib kompatibel");
        assert!(parsed.policy.enforce_browser_policy);
        assert!(parsed.policy.block_incognito);
        assert!(parsed.policy.block_guest_mode);
        assert!(parsed.policy.block_delete_history);
        assert!(parsed.policy.block_dns_over_https);
        assert!(parsed.policy.block_browser_extensions);
        assert!(!parsed.policy.enforce_user_lockdown);
        assert!(parsed
            .policy
            .blocked_portable_exes
            .contains(&"powershell.exe".to_string()));
        assert!(parsed
            .policy
            .blocked_portable_exes
            .contains(&"tor.exe".to_string()));
        assert_eq!(parsed.policy.windows_update_mode, "default");
        assert!(!parsed.policy.block_driver_updates);
        assert_eq!(
            parsed.server.get_call_it_url(),
            "https://itms.domain.com/network/api/agent/call-it/"
        );
    }

    #[test]
    fn test_policy_config_granular_overrides() {
        let granular_toml = r#"
[server]
url = "https://itms.domain.com/network/api/telemetry/push/"
agent_key = "key-123"

[tracker]
window_sampling_secs = 3

[storage]
db_path = "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db"

[logging]
level = "info"

[policy]
enforce_browser_policy = true
block_incognito = false
block_guest_mode = true
block_delete_history = false
block_dns_over_https = false
block_browser_extensions = false
browser_history_interval_secs = 60
enforce_user_lockdown = true
blocked_portable_exes = ["powershell.exe", "brave.exe"]
windows_update_mode = "managed_manual"
block_driver_updates = true
"#;
        let parsed: AgentConfig = toml::from_str(granular_toml).expect("agent.toml granular harus valid");
        assert!(parsed.policy.enforce_browser_policy);
        assert!(!parsed.policy.block_incognito);
        assert!(parsed.policy.block_guest_mode);
        assert!(!parsed.policy.block_delete_history);
        assert!(!parsed.policy.block_dns_over_https);
        assert!(!parsed.policy.block_browser_extensions);
        assert_eq!(parsed.policy.browser_history_interval_secs, 60);
        assert!(parsed.policy.enforce_user_lockdown);
        assert_eq!(
            parsed.policy.blocked_portable_exes,
            vec!["powershell.exe".to_string(), "brave.exe".to_string()]
        );
        assert_eq!(parsed.policy.windows_update_mode, "managed_manual");
        assert!(parsed.policy.block_driver_updates);

        // Pastikan partial JSON dari ServerPushResponse (Fase 7 & 8 IPAM) juga backward-compatible
        let partial_json = r#"{"enforce_browser_policy": true, "block_incognito": false}"#;
        let json_policy: PolicyConfig = serde_json::from_str(partial_json).expect("partial policy_config JSON harus valid");
        assert!(json_policy.enforce_browser_policy);
        assert!(!json_policy.block_incognito);
        assert!(json_policy.block_guest_mode);
        assert!(json_policy.block_delete_history);
        assert!(json_policy.block_dns_over_https);
        assert!(json_policy.block_browser_extensions);
        assert!(!json_policy.enforce_user_lockdown);
        assert_eq!(json_policy.windows_update_mode, "default");
        assert!(!json_policy.block_driver_updates);

        // Kontrak penuh Fase 8 dari itms-pro v2.11.0
        let full_v8_json = r#"{
            "enforce_browser_policy": true,
            "block_incognito": false,
            "block_guest_mode": true,
            "block_delete_history": true,
            "block_dns_over_https": true,
            "block_browser_extensions": true,
            "browser_history_interval_secs": 120,
            "enforce_user_lockdown": false,
            "blocked_portable_exes": ["powershell.exe", "powershell_ise.exe", "pwsh.exe", "opera.exe", "brave.exe", "tor.exe"],
            "windows_update_mode": "managed_manual",
            "block_driver_updates": true
        }"#;
        let v8_policy: PolicyConfig = serde_json::from_str(full_v8_json).expect("kontrak penuh Fase 8 harus valid");
        assert_eq!(v8_policy.windows_update_mode, "managed_manual");
        assert!(v8_policy.block_driver_updates);
        assert!(!v8_policy.block_incognito);
    }

    #[test]
    fn test_normalize_windows_update_mode() {
        assert_eq!(normalize_windows_update_mode("default"), "default");
        assert_eq!(normalize_windows_update_mode("managed_manual"), "managed_manual");
        assert_eq!(normalize_windows_update_mode("  MANAGED_MANUAL "), "managed_manual");
        assert_eq!(normalize_windows_update_mode("full_block"), "full_block");
        assert_eq!(normalize_windows_update_mode("FULL_BLOCK"), "full_block");
        assert_eq!(normalize_windows_update_mode(""), "default");
        assert_eq!(normalize_windows_update_mode("unknown_value"), "default");
    }

    #[test]
    fn test_atomic_write_back_preserves_other_sections_and_comments() {
        let original_toml = r#"# Header komentar penting
[server]
# URL server produksi
url = "https://itms.prod.local/network/api/telemetry/push/"
agent_key = "super-secret-key-999"
flusher_interval_secs = 45

[agent]
custom_tag = "kasir-lantai-1"

[eventlog]
enabled = true

[tracker]
window_sampling_secs = 3
idle_threshold_secs = 300

[storage]
db_path = "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db"
max_db_size_mb = 50

[logging]
level = "info"

[policy]
# Komentar lama di policy
enforce_browser_policy = true
block_incognito = true
"#;

        let new_policy = PolicyConfig {
            enforce_browser_policy: true,
            block_incognito: false,
            block_guest_mode: true,
            block_delete_history: true,
            block_dns_over_https: true,
            browser_history_interval_secs: 90,
            block_browser_extensions: true,
            enforce_user_lockdown: true,
            blocked_portable_exes: vec!["powershell.exe".to_string(), "tor.exe".to_string()],
            windows_update_mode: "  MANAGED_MANUAL ".to_string(),
            block_driver_updates: true,
        };

        let unique_dir = std::env::temp_dir().join(format!(
            "itms_policy_test_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&unique_dir).unwrap();
        let toml_path = unique_dir.join("agent.toml");
        std::fs::write(&toml_path, original_toml).unwrap();

        persist_policy_to_toml(&toml_path, &new_policy).expect("atomic write-back harus sukses");

        // Pastikan tidak ada file temp tersisa
        let leftover_tmp = unique_dir.join(format!("agent.toml.tmp.{}", std::process::id()));
        assert!(!leftover_tmp.exists(), "file temp harus sudah direname");

        let written = std::fs::read_to_string(&toml_path).unwrap();
        // Pastikan komentar dan section lain tetap utuh 100%
        assert!(written.contains("# Header komentar penting"));
        assert!(written.contains("# URL server produksi"));
        assert!(written.contains("url = \"https://itms.prod.local/network/api/telemetry/push/\""));
        assert!(written.contains("agent_key = \"super-secret-key-999\""));
        assert!(written.contains("[agent]"));
        assert!(written.contains("custom_tag = \"kasir-lantai-1\""));
        assert!(written.contains("[eventlog]"));
        assert!(written.contains("enabled = true"));
        assert!(written.contains("windows_update_mode = \"managed_manual\""));
        assert!(written.contains("block_driver_updates = true"));

        // Pastikan hasil write-back bisa di-load ulang secara valid oleh AgentConfig
        let reloaded = AgentConfig::load_from_file(&toml_path).expect("reloaded agent.toml harus valid");
        assert_eq!(reloaded.server.url, "https://itms.prod.local/network/api/telemetry/push/");
        assert_eq!(reloaded.server.agent_key, "super-secret-key-999");
        assert_eq!(reloaded.server.flusher_interval_secs, 45);
        assert!(!reloaded.policy.block_incognito);
        assert!(reloaded.policy.enforce_user_lockdown);
        assert_eq!(reloaded.policy.browser_history_interval_secs, 90);
        assert_eq!(reloaded.policy.windows_update_mode, "managed_manual");
        assert!(reloaded.policy.block_driver_updates);
        assert_eq!(
            reloaded.policy.blocked_portable_exes,
            vec!["powershell.exe".to_string(), "tor.exe".to_string()]
        );

        let _ = std::fs::remove_dir_all(&unique_dir);
    }

    #[test]
    fn test_update_policy_section_creates_policy_table_when_missing() {
        let minimal_toml = r#"[server]
url = "https://itms.domain.com/network/api/telemetry/push/"
agent_key = "key-abc"

[tracker]
window_sampling_secs = 3

[storage]
db_path = "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db"

[logging]
level = "info"
"#;
        let policy = PolicyConfig {
            windows_update_mode: "full_block".to_string(),
            block_driver_updates: true,
            ..PolicyConfig::default()
        };
        let updated = update_policy_section_in_toml_str(minimal_toml, &policy).unwrap();
        let parsed: AgentConfig = toml::from_str(&updated).unwrap();
        assert_eq!(parsed.server.agent_key, "key-abc");
        assert_eq!(parsed.policy.windows_update_mode, "full_block");
        assert!(parsed.policy.block_driver_updates);
    }
}
