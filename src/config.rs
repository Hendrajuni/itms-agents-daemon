use serde::{Deserialize, Serialize};
use std::path::Path;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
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
        }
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
        // Cek path konfigurasi berurutan:
        // 1. Direktori yang sama atau subfolder 'config' di sebelah binary (.exe)
        // 2. Relative path 'config/agent.toml'
        // 3. %PROGRAMDATA%\ITMS\agent.toml
        if let Ok(exe_path) = std::env::current_exe() {
            if let Some(parent) = exe_path.parent() {
                let exe_config = parent.join("config").join("agent.toml");
                if exe_config.exists() {
                    if let Ok(cfg) = Self::load_from_file(exe_config) {
                        return cfg;
                    }
                }
                let direct_config = parent.join("agent.toml");
                if direct_config.exists() {
                    if let Ok(cfg) = Self::load_from_file(direct_config) {
                        return cfg;
                    }
                }
            }
        }

        let local_cfg = Path::new("config/agent.toml");
        if local_cfg.exists() {
            if let Ok(cfg) = Self::load_from_file(local_cfg) {
                return cfg;
            }
        }

        let progdata_cfg = Path::new(r"C:\ProgramData\ITMS\agent.toml");
        if progdata_cfg.exists() {
            if let Ok(cfg) = Self::load_from_file(progdata_cfg) {
                return cfg;
            }
        }

        Self::default()
    }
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

        // Pastikan partial JSON dari ServerPushResponse (Fase 7 IPAM) juga backward-compatible
        let partial_json = r#"{"enforce_browser_policy": true, "block_incognito": false}"#;
        let json_policy: PolicyConfig = serde_json::from_str(partial_json).expect("partial policy_config JSON harus valid");
        assert!(json_policy.enforce_browser_policy);
        assert!(!json_policy.block_incognito);
        assert!(json_policy.block_guest_mode);
        assert!(json_policy.block_delete_history);
        assert!(json_policy.block_dns_over_https);
        assert!(json_policy.block_browser_extensions);
        assert!(!json_policy.enforce_user_lockdown);
    }
}
