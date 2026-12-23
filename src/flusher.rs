use crate::browser_policy;
use crate::classifier::is_ignored_network_process_or_domain;
use crate::config::{self, DeviceConfig, PolicyConfig, ServerConfig};
use crate::hardening;
use crate::hardware::{HardwareCollector, SystemMetrics};
use crate::patch_scanner::{self, PatchCommand, PatchInventoryPayload};
use crate::remote_support::{self, RustDeskServerConfig};
use crate::screenshot;
use crate::software::{InstalledApp, SoftwareScanner};
use crate::spec::{DeviceSpec, SpecCollector};
use crate::storage::TelemetryStorage;
use crate::windows_update_policy;
use chrono::Utc;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

#[derive(Debug, Serialize, Deserialize)]
pub struct TelemetryActivityItem {
    pub domain: String,
    pub app_name: String,
    pub category: String,
    pub duration_seconds: u32,
    pub total_bytes: u64,
    pub source_type: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BrowserVisitPayloadItem {
    pub domain: String,
    pub page_title: String,
    pub browser: String,
    pub visit_count: u32,
    pub last_visited_at: String,
    pub source_type: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct TelemetryPayload {
    pub agent_version: String,
    pub machine_uuid: String,
    pub hostname: String,
    pub mac_address: String,
    pub ip_address: String,
    pub timestamp: String,
    pub is_full_inventory: bool,
    pub metrics: SystemMetrics,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_spec: Option<DeviceSpec>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed_apps: Option<Vec<InstalledApp>>,
    pub activities: Vec<TelemetryActivityItem>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub browser_visits: Vec<BrowserVisitPayloadItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rustdesk_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rustdesk_status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch_inventory: Option<PatchInventoryPayload>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct EventLogPayloadItem {
    pub timestamp: String,
    pub hostname: String,
    pub host_ip: String,
    pub machine_uuid: String,
    pub event_id: u32,
    pub channel: String,
    pub severity: String,
    pub provider: String,
    pub message: String,
    pub details: serde_json::Value,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SecurityConfigPayload {
    #[serde(default)]
    pub admin_password_hash: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    pub updated_at: Option<String>,
}

/// Struktur deserialisasi respons server ITMS (termasuk antrean perintah Two-Way Command Queue)
#[derive(Debug, Clone, Deserialize)]
pub struct ServerPushResponse {
    #[serde(default)]
    #[allow(dead_code)]
    pub status: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub remote_command: Option<String>,
    #[serde(default)]
    pub rustdesk_config: Option<RustDeskServerConfig>,
    #[serde(default)]
    pub security_config: Option<SecurityConfigPayload>,
    #[serde(default)]
    pub policy_config: Option<PolicyConfig>,
    #[serde(default)]
    pub patch_command: Option<PatchCommand>,
}

pub struct TelemetryFlusher {
    server_cfg: ServerConfig,
    device_cfg: DeviceConfig,
    storage: Arc<TelemetryStorage>,
    client: reqwest::Client,
    last_inventory_sync: Arc<Mutex<Option<Instant>>>,
    force_full_sync: Arc<AtomicBool>,
    rustdesk_installing: Arc<AtomicBool>,
    last_rustdesk_config: Arc<RwLock<Option<RustDeskServerConfig>>>,
    screenshot_capturing: Arc<AtomicBool>,
    patch_task_running: Arc<AtomicBool>,
    server_connected: Arc<AtomicBool>,
    active_policy: Arc<RwLock<PolicyConfig>>,
    config_path: PathBuf,
}

impl TelemetryFlusher {
    pub fn new(
        server_cfg: ServerConfig,
        device_cfg: DeviceConfig,
        storage: Arc<TelemetryStorage>,
        rustdesk_installing: Arc<AtomicBool>,
        last_rustdesk_config: Arc<RwLock<Option<RustDeskServerConfig>>>,
        server_connected: Arc<AtomicBool>,
        initial_policy: PolicyConfig,
        config_path: PathBuf,
    ) -> Self {
        let timeout = Duration::from_secs(server_cfg.request_timeout_secs);
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            server_cfg,
            device_cfg,
            storage,
            client,
            last_inventory_sync: Arc::new(Mutex::new(None)),
            force_full_sync: Arc::new(AtomicBool::new(false)),
            rustdesk_installing,
            last_rustdesk_config,
            screenshot_capturing: Arc::new(AtomicBool::new(false)),
            patch_task_running: Arc::new(AtomicBool::new(false)),
            server_connected,
            active_policy: Arc::new(RwLock::new(initial_policy.normalized())),
            config_path,
        }
    }

    /// Melakukan push batch rekaman dari offline SQLite ke ITMS backend,
    /// serta mengelola sinkronisasi penuh profil hardware & software inventory.
    pub async fn flush_once(&self, hardware: &mut HardwareCollector) -> Result<usize, Box<dyn std::error::Error>> {
        let mut sync_guard = self.last_inventory_sync.lock().await;
        let is_forced = self.force_full_sync.swap(false, Ordering::SeqCst);

        // Tentukan apakah perlu mengirimkan Full Inventory (saat start pertama kali, jadwal 24 jam, atau dipicu on-demand TRIGGER_FULL_SCAN)
        let should_full_sync = is_forced || match *sync_guard {
            None => true,
            Some(last) => last.elapsed() >= Duration::from_secs(24 * 3600),
        };

        let unsynced = self.storage.get_unsynced_batch(self.server_cfg.batch_size)?;
        let unsynced_visits = self.storage.get_unsynced_browser_visits(self.server_cfg.batch_size)?;

        // Jika tidak ada data aktivitas maupun kunjungan browser dan tidak sedang dalam jadwal full sync, lewati
        if unsynced.is_empty() && unsynced_visits.is_empty() && !should_full_sync {
            debug!("Tidak ada data telemetri yang perlu di-flush.");
            return Ok(0);
        }

        let identity = hardware.get_identity();
        let metrics = hardware.get_metrics();
        let timestamp = Utc::now().to_rfc3339();

        let mut ids = Vec::new();
        let mut activities = Vec::new();
        let mut visit_ids = Vec::new();
        let mut browser_visits = Vec::new();

        for v in unsynced_visits {
            if let Some(id) = v.id {
                visit_ids.push(id);
            }
            browser_visits.push(BrowserVisitPayloadItem {
                domain: v.domain,
                page_title: v.page_title,
                browser: v.browser,
                visit_count: v.visit_count,
                last_visited_at: v.last_visited_at,
                source_type: v.source_type,
            });
        }

        for item in unsynced {
            // Abaikan proses internal Windows atau proses yang gagal di-resolve namanya (pid_*.exe)
            if is_ignored_network_process_or_domain(&item.domain)
                || is_ignored_network_process_or_domain(&item.app_name)
            {
                if let Some(id) = item.id {
                    ids.push(id); // Tandai agar dibersihkan dari antrean lokal SQLite
                }
                continue; // JANGAN kirim ke server ITMS
            }

            if let Some(id) = item.id {
                ids.push(id);
            }
            activities.push(TelemetryActivityItem {
                domain: item.domain,
                app_name: item.app_name,
                category: item.category,
                duration_seconds: item.duration_seconds,
                total_bytes: item.total_bytes,
                source_type: item.source_type,
            });
        }

        // Jika semua entri unsynced adalah proses internal yang diabaikan, tidak ada browser_visits, dan tidak sedang full sync
        if activities.is_empty() && browser_visits.is_empty() && !should_full_sync {
            if !ids.is_empty() {
                self.storage.delete_or_mark_synced(&ids)?;
                debug!("Dibersihkan {} entri proses internal/unresolved dari antrean SQLite.", ids.len());
            }
            debug!("Tidak ada data telemetri valid yang perlu di-flush.");
            return Ok(0);
        }

        let count = activities.len();
        let visits_count = browser_visits.len();
        let total_sent_bytes: u64 = activities.iter().map(|a| a.total_bytes).sum();
        let effective_ip = self.device_cfg.override_ip.as_deref().unwrap_or(&identity.ip_address);
        let effective_mac = self.device_cfg.override_mac.as_deref().unwrap_or(&identity.mac_address);
        let effective_hostname = self.device_cfg.override_hostname.as_deref().unwrap_or(&identity.hostname);

        let (device_spec, installed_apps) = if should_full_sync {
            info!("Memicu Full Inventory Sync (Spesifikasi Hardware & Audit Software Terinstal)...");
            let spec = SpecCollector::collect();
            let apps = SoftwareScanner::scan_installed_apps();
            (Some(spec), Some(apps))
        } else {
            (None, None)
        };

        let rd_status = remote_support::collect_rustdesk_status();
        let metrics_for_patch = metrics.clone();

        let payload = TelemetryPayload {
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            machine_uuid: identity.machine_uuid.clone(),
            hostname: effective_hostname.to_string(),
            mac_address: effective_mac.to_string(),
            ip_address: effective_ip.to_string(),
            timestamp,
            is_full_inventory: should_full_sync,
            metrics,
            device_spec,
            installed_apps,
            activities,
            browser_visits,
            rustdesk_id: rd_status.rustdesk_id,
            rustdesk_status: Some(rd_status.rustdesk_status),
            patch_inventory: None,
        };

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(key_val) = HeaderValue::from_str(&self.server_cfg.agent_key) {
            headers.insert("X-ITMS-Agent-Key", key_val);
        }
        if let Ok(uuid_val) = HeaderValue::from_str(&identity.machine_uuid) {
            headers.insert("X-Machine-UUID", uuid_val);
        }

        if should_full_sync {
            info!(
                "Mengirim payload FULL INVENTORY & {} aktivitas telemetri ke {}...",
                count, self.server_cfg.url
            );
        } else {
            info!("Mengirim batch {} aktivitas telemetri ke {}...", count, self.server_cfg.url);
        }

        let res = match self.client.post(&self.server_cfg.url)
            .headers(headers)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                self.server_connected.store(false, Ordering::Relaxed);
                return Err(e.into());
            }
        };

        if res.status().is_success() {
            self.server_connected.store(true, Ordering::Relaxed);
            let status_code = res.status().as_u16();
            let resp_text = res.text().await.unwrap_or_default();

            // Two-Way Command Queue, Security Config Sync & Remote Support Config Sync
            if let Ok(server_resp) = serde_json::from_str::<ServerPushResponse>(&resp_text) {
                if let Some(sec_cfg) = server_resp.security_config {
                    if let Some(ref hash) = sec_cfg.admin_password_hash {
                        let trimmed = hash.trim();
                        if !trimmed.is_empty() && hardening::is_valid_admin_password_hash(trimmed) {
                            match hardening::save_synced_admin_password_hash(trimmed) {
                                Ok(true) => info!("Security Config: admin_password_hash diperbarui dan dikunci (SYSTEM-only) di {}.", hardening::SECURITY_CACHE_PATH),
                                Ok(false) => debug!("Security Config: admin_password_hash sudah sinkron."),
                                Err(e) => warn!("Gagal menyimpan admin_password_hash ke security.dat: {}", e),
                            }
                        }
                    }
                }

                if let Some(ref p_cfg) = server_resp.policy_config {
                    let normalized_new = p_cfg.normalized();
                    let policy_changed = self
                        .active_policy
                        .read()
                        .map(|cur| *cur != normalized_new)
                        .unwrap_or(true);

                    if policy_changed {
                        info!(
                            "⚡ Menerima live policy_config baru dari server ITMS (enforce_browser_policy={}, block_incognito={}, enforce_user_lockdown={}, windows_update_mode={}, block_driver_updates={}). Menerapkan tanpa restart...",
                            normalized_new.enforce_browser_policy,
                            normalized_new.block_incognito,
                            normalized_new.enforce_user_lockdown,
                            normalized_new.windows_update_mode,
                            normalized_new.block_driver_updates
                        );
                        browser_policy::enforce_enterprise_browser_policies(&normalized_new);
                        browser_policy::init_user_lockdown(&normalized_new);
                        windows_update_policy::enforce_windows_update_policy(&normalized_new);

                        match config::persist_policy_to_toml(&self.config_path, &normalized_new) {
                            Ok(()) => info!(
                                "Offline Policy Persistence: section [policy] berhasil disimpan secara atomik ke {}.",
                                self.config_path.display()
                            ),
                            Err(e) => warn!(
                                "Gagal menyimpan Offline Policy Persistence ke {}: {}",
                                self.config_path.display(),
                                e
                            ),
                        }

                        if let Ok(mut guard) = self.active_policy.write() {
                            *guard = normalized_new;
                        }
                    } else {
                        debug!("Live policy_config dari server identik dengan policy aktif saat ini; lewati apply & write-back.");
                    }
                }

                if server_resp.command.as_deref() == Some("TRIGGER_FULL_SCAN") {
                    info!("⚡ Menerima perintah TRIGGER_FULL_SCAN dari server ITMS! Menjadwalkan full audit scan...");
                    self.force_full_sync.store(true, Ordering::SeqCst);
                }

                if let Some(patch_cmd) = server_resp.patch_command {
                    self.dispatch_patch_command(
                        patch_cmd,
                        identity.machine_uuid.clone(),
                        effective_hostname.to_string(),
                        effective_mac.to_string(),
                        effective_ip.to_string(),
                        metrics_for_patch.clone(),
                    );
                }

                if let Some(ref rd_cfg) = server_resp.rustdesk_config {
                    if let Ok(mut guard) = self.last_rustdesk_config.write() {
                        *guard = Some(rd_cfg.clone());
                    }
                }

                match server_resp.remote_command.as_deref() {
                    Some("INSTALL_RUSTDESK") => {
                        if let Some(rd_cfg) = server_resp.rustdesk_config.clone() {
                            if remote_support::spawn_install_rustdesk_async(
                                &tokio::runtime::Handle::current(),
                                self.rustdesk_installing.clone(),
                                self.server_cfg.clone(),
                                identity.machine_uuid.clone(),
                                rd_cfg,
                            ) {
                                info!("⚡ Menerima perintah INSTALL_RUSTDESK dari server ITMS! Memulai instalasi di background...");
                            } else {
                                info!("Perintah INSTALL_RUSTDESK diabaikan karena proses instalasi sedang berjalan.");
                            }
                        } else {
                            warn!("Menerima INSTALL_RUSTDESK tetapi rustdesk_config tidak tersedia di respons server.");
                        }
                    }
                    Some("CAPTURE_SCREENSHOT") => {
                        if self
                            .screenshot_capturing
                            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            info!("⚡ Menerima perintah CAPTURE_SCREENSHOT dari server ITMS! Memulai capture di background...");
                            let cap_flag = self.screenshot_capturing.clone();
                            let srv_cfg = self.server_cfg.clone();
                            let uuid_str = identity.machine_uuid.clone();
                            let ip_str = effective_ip.to_string();
                            tokio::spawn(async move {
                                screenshot::capture_and_upload_screenshot(srv_cfg, uuid_str, ip_str)
                                    .await;
                                cap_flag.store(false, Ordering::SeqCst);
                            });
                        } else {
                            info!("Perintah CAPTURE_SCREENSHOT diabaikan karena proses capture sebelumnya masih berjalan.");
                        }

                        if let Some(rd_cfg) = server_resp.rustdesk_config {
                            remote_support::apply_rustdesk_config(&rd_cfg);
                        }
                    }
                    _ => {
                        if let Some(rd_cfg) = server_resp.rustdesk_config {
                            remote_support::apply_rustdesk_config(&rd_cfg);
                        }
                    }
                }
            }

            if should_full_sync {
                info!(
                    "Full Inventory Sync SUKSES terkirim (HTTP {}). Server respon: {}",
                    status_code, resp_text
                );
                *sync_guard = Some(Instant::now());
            } else {
                if total_sent_bytes > 0 {
                    info!(
                        "Batch {} telemetri sukses terkirim (HTTP {}). Total traffic terkirim: {} KB ({} MB)",
                        count, status_code, total_sent_bytes / 1024, total_sent_bytes / (1024 * 1024)
                    );
                } else {
                    info!("Batch {} telemetri sukses terkirim (HTTP {}).", count, status_code);
                }
            }

            if !ids.is_empty() {
                self.storage.delete_or_mark_synced(&ids)?;
            }
            if !visit_ids.is_empty() {
                self.storage.delete_synced_browser_visits(&visit_ids)?;
                info!("Batch {} kunjungan browser (Visited Websites) sukses terkirim.", visits_count);
            }
            Ok(count + visits_count)
        } else {
            self.server_connected.store(false, Ordering::Relaxed);
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            error!("Server menolak pengiriman telemetri (HTTP {}): {}", status, body);
            Err(format!("HTTP Error {}: {}", status, body).into())
        }
    }

    /// Menjalankan perintah Patch Management (`SCAN_PATCHES` / `INSTALL_PATCHES`) di background task
    /// dengan guard anti-concurrent agar tidak memblokir loop heartbeat utama, lalu segera mengirim
    /// hasil `patch_inventory` ke `/network/api/telemetry/push/`.
    fn dispatch_patch_command(
        &self,
        patch_cmd: PatchCommand,
        machine_uuid: String,
        hostname: String,
        mac_address: String,
        ip_address: String,
        metrics: SystemMetrics,
    ) {
        let action_upper = patch_cmd.action.trim().to_ascii_uppercase();
        if action_upper != "SCAN_PATCHES" && action_upper != "INSTALL_PATCHES" {
            warn!(
                "Menerima patch_command dengan action tidak dikenali '{}'; diabaikan.",
                patch_cmd.action
            );
            return;
        }

        if self
            .patch_task_running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            info!(
                "Perintah {} diabaikan karena operasi Patch Management sebelumnya masih berjalan.",
                action_upper
            );
            return;
        }

        info!(
            "⚡ Menerima perintah patch_command '{}' dari server ITMS! Menjalankan di background...",
            action_upper
        );

        struct FlagResetGuard(Arc<AtomicBool>);
        impl Drop for FlagResetGuard {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }

        let running_flag = self.patch_task_running.clone();
        let policy_snapshot = self
            .active_policy
            .read()
            .map(|p| p.clone())
            .unwrap_or_default();
        let client = self.client.clone();
        let server_cfg = self.server_cfg.clone();
        let server_connected = self.server_connected.clone();

        tokio::spawn(async move {
            let _reset_guard = FlagResetGuard(running_flag);

            let inventory_res = tokio::task::spawn_blocking(move || {
                if action_upper == "SCAN_PATCHES" {
                    patch_scanner::scan_patches(&policy_snapshot, patch_cmd.include_drivers)
                } else {
                    patch_scanner::install_patches(&policy_snapshot, &patch_cmd.update_uids)
                }
            })
            .await;

            let inventory = match inventory_res {
                Ok(inv) => inv,
                Err(e) => {
                    error!("Background task Patch Management gagal join: {}", e);
                    PatchInventoryPayload {
                        os_family: "windows".to_string(),
                        reboot_required: false,
                        command_status: format!("Patch task failed: {}", e),
                        pending: Vec::new(),
                        installed: Vec::new(),
                    }
                }
            };

            let rd_status = remote_support::collect_rustdesk_status();
            let payload = TelemetryPayload {
                agent_version: env!("CARGO_PKG_VERSION").to_string(),
                machine_uuid: machine_uuid.clone(),
                hostname,
                mac_address,
                ip_address,
                timestamp: Utc::now().to_rfc3339(),
                is_full_inventory: false,
                metrics,
                device_spec: None,
                installed_apps: None,
                activities: Vec::new(),
                browser_visits: Vec::new(),
                rustdesk_id: rd_status.rustdesk_id,
                rustdesk_status: Some(rd_status.rustdesk_status),
                patch_inventory: Some(inventory),
            };

            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            if let Ok(key_val) = HeaderValue::from_str(&server_cfg.agent_key) {
                headers.insert("X-ITMS-Agent-Key", key_val);
            }
            if let Ok(uuid_val) = HeaderValue::from_str(&machine_uuid) {
                headers.insert("X-Machine-UUID", uuid_val);
            }

            info!(
                "Mengirim hasil patch_inventory ke {}...",
                server_cfg.url
            );
            match client
                .post(&server_cfg.url)
                .headers(headers)
                .json(&payload)
                .send()
                .await
            {
                Ok(res) if res.status().is_success() => {
                    server_connected.store(true, Ordering::Relaxed);
                    info!(
                        "Patch Inventory SUKSES terkirim ke server ITMS (HTTP {}).",
                        res.status().as_u16()
                    );
                }
                Ok(res) => {
                    let status = res.status();
                    let body = res.text().await.unwrap_or_default();
                    warn!(
                        "Server menolak pengiriman patch_inventory (HTTP {}): {}",
                        status, body
                    );
                }
                Err(e) => {
                    warn!("Gagal mengirim patch_inventory ke server ITMS: {}", e);
                }
            }
        });
    }

    /// Melakukan push batch event log dari SQLite lokal ke ITMS endpoint `/network/api/logs/ingest/`
    pub async fn flush_event_logs(&self, hardware: &mut HardwareCollector) -> Result<usize, Box<dyn std::error::Error>> {
        let unsynced = self.storage.get_unsynced_event_logs(50)?;
        if unsynced.is_empty() {
            return Ok(0);
        }

        let identity = hardware.get_identity();
        let effective_ip = self.device_cfg.override_ip.as_deref().unwrap_or(&identity.ip_address);
        let effective_hostname = self.device_cfg.override_hostname.as_deref().unwrap_or(&identity.hostname);

        let mut ids = Vec::new();
        let mut payload_items = Vec::new();

        for item in unsynced {
            if let Some(id) = item.id {
                ids.push(id);
            }
            let details: serde_json::Value = serde_json::from_str(&item.details_json)
                .unwrap_or_else(|_| serde_json::json!({}));

            payload_items.push(EventLogPayloadItem {
                timestamp: item.timestamp,
                hostname: if effective_hostname != "localhost" && !effective_hostname.is_empty() {
                    effective_hostname.to_string()
                } else {
                    item.hostname
                },
                host_ip: effective_ip.to_string(),
                machine_uuid: identity.machine_uuid.clone(),
                event_id: item.event_id,
                channel: item.channel,
                severity: item.severity,
                provider: item.provider,
                message: item.message,
                details,
            });
        }

        let logs_url = self.server_cfg.get_logs_url();
        let count = payload_items.len();

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(key_val) = HeaderValue::from_str(&self.server_cfg.agent_key) {
            headers.insert("X-ITMS-Agent-Key", key_val.clone());
            headers.insert("X-ITMS-Agent-Token", key_val);
        }
        if let Ok(uuid_val) = HeaderValue::from_str(&identity.machine_uuid) {
            headers.insert("X-Machine-UUID", uuid_val);
        }

        info!("Mengirim batch {} Windows EventLog ke {}...", count, logs_url);

        let res = self.client.post(&logs_url)
            .headers(headers)
            .json(&payload_items)
            .send()
            .await?;

        if res.status().is_success() {
            let status_code = res.status().as_u16();
            info!("Batch {} Windows EventLog SUKSES terkirim ke server (HTTP {}).", count, status_code);
            if !ids.is_empty() {
                self.storage.delete_or_mark_synced_event_logs(&ids)?;
            }
            Ok(count)
        } else {
            self.server_connected.store(false, Ordering::Relaxed);
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            warn!("Server menolak pengiriman event log (HTTP {}): {}", status, body);
            Err(format!("HTTP Error {}: {}", status, body).into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_server_push_response_command() {
        let json_with_cmd = r#"{"status": "success", "is_full_inventory": false, "command": "TRIGGER_FULL_SCAN"}"#;
        let parsed: ServerPushResponse = serde_json::from_str(json_with_cmd).unwrap();
        assert_eq!(parsed.status, "success");
        assert_eq!(parsed.command.as_deref(), Some("TRIGGER_FULL_SCAN"));

        let json_without_cmd = r#"{"status": "success", "agent_telemetry_ingested": 5}"#;
        let parsed2: ServerPushResponse = serde_json::from_str(json_without_cmd).unwrap();
        assert_eq!(parsed2.status, "success");
        assert_eq!(parsed2.command, None);
        assert!(parsed2.rustdesk_config.is_none());

        let json_with_rd = r#"{
            "status": "success",
            "command": null,
            "remote_command": "INSTALL_RUSTDESK",
            "rustdesk_config": {
                "enabled": true,
                "id_server": "remote.client.test",
                "relay_server": "remote.client.test",
                "public_key": "PUBKEY123==",
                "default_policy": "attended",
                "remote_policy": "attended",
                "installer_download_url": "/network/api/remote-support/rustdesk-installer/",
                "installer_sha256": "327f60f9985699343bc311aeca4a9f09bc74e20480b6f2a1c83ad7cf741a746a"
            },
            "security_config": {
                "admin_password_hash": "sha256-iter$100000$0123456789abcdef0123456789abcdef$327f60f9985699343bc311aeca4a9f09bc74e20480b6f2a1c83ad7cf741a746a",
                "updated_at": "2026-12-11T08:10:00+00:00"
            }
        }"#;
        let parsed3: ServerPushResponse = serde_json::from_str(json_with_rd).unwrap();
        assert_eq!(parsed3.remote_command.as_deref(), Some("INSTALL_RUSTDESK"));
        let rd = parsed3.rustdesk_config.expect("rustdesk_config harus ter-parse");
        assert!(rd.enabled);
        assert_eq!(rd.id_server, "remote.client.test");
        assert_eq!(rd.remote_policy, "attended");
        assert_eq!(
            rd.installer_download_url,
            "/network/api/remote-support/rustdesk-installer/"
        );
        let sec = parsed3.security_config.expect("security_config harus ter-parse");
        let sec_hash = sec.admin_password_hash.expect("admin_password_hash harus ada");
        assert!(hardening::is_valid_admin_password_hash(&sec_hash));

        let json_capture = r#"{
            "status": "success",
            "remote_command": "CAPTURE_SCREENSHOT",
            "rustdesk_config": {
                "enabled": true,
                "id_server": "remote.domain.com",
                "relay_server": "remote.domain.com",
                "public_key": "PUBKEY==",
                "default_policy": "unattended",
                "remote_policy": "unattended",
                "unattended_password": "SecretUnattended#2026",
                "harden_rustdesk_service": true
            }
        }"#;
        let parsed4: ServerPushResponse = serde_json::from_str(json_capture).unwrap();
        assert_eq!(parsed4.remote_command.as_deref(), Some("CAPTURE_SCREENSHOT"));
        assert!(parsed4.policy_config.is_none());
        let rd4 = parsed4.rustdesk_config.expect("rustdesk_config harus ter-parse");
        assert_eq!(rd4.remote_policy, "unattended");
        assert_eq!(rd4.unattended_password, "SecretUnattended#2026");
        assert!(rd4.harden_rustdesk_service);

        let json_policy = r#"{
            "status": "success",
            "policy_config": {
                "enforce_browser_policy": true,
                "block_incognito": false,
                "block_delete_history": false,
                "enforce_user_lockdown": true,
                "windows_update_mode": "managed_manual",
                "block_driver_updates": true
            }
        }"#;
        let parsed5: ServerPushResponse = serde_json::from_str(json_policy).unwrap();
        let p_cfg = parsed5.policy_config.expect("policy_config harus ter-parse");
        assert!(p_cfg.enforce_browser_policy);
        assert!(!p_cfg.block_incognito);
        assert!(p_cfg.block_guest_mode);
        assert!(!p_cfg.block_delete_history);
        assert!(p_cfg.block_dns_over_https);
        assert!(p_cfg.block_browser_extensions);
        assert!(p_cfg.enforce_user_lockdown);
        assert_eq!(p_cfg.windows_update_mode, "managed_manual");
        assert!(p_cfg.block_driver_updates);

        // Mode local: server mengirim policy_config: null -> None (tidak menimpa agent.toml)
        let json_policy_null = r#"{"status": "success", "policy_config": null}"#;
        let parsed6: ServerPushResponse = serde_json::from_str(json_policy_null).unwrap();
        assert!(parsed6.policy_config.is_none());
        assert!(parsed6.patch_command.is_none());

        // Fase 9: SCAN_PATCHES
        let json_patch_scan = r#"{
            "status": "success",
            "patch_command": {
                "action": "SCAN_PATCHES",
                "include_drivers": true
            }
        }"#;
        let parsed7: ServerPushResponse = serde_json::from_str(json_patch_scan).unwrap();
        let cmd7 = parsed7.patch_command.expect("patch_command SCAN_PATCHES harus ter-parse");
        assert_eq!(cmd7.action, "SCAN_PATCHES");
        assert!(cmd7.include_drivers);
        assert!(cmd7.update_uids.is_empty());

        // Fase 9: INSTALL_PATCHES
        let json_patch_install = r#"{
            "status": "success",
            "patch_command": {
                "action": "INSTALL_PATCHES",
                "update_uids": ["guid-1", "guid-2"]
            }
        }"#;
        let parsed8: ServerPushResponse = serde_json::from_str(json_patch_install).unwrap();
        let cmd8 = parsed8.patch_command.expect("patch_command INSTALL_PATCHES harus ter-parse");
        assert_eq!(cmd8.action, "INSTALL_PATCHES");
        assert!(!cmd8.include_drivers);
        assert_eq!(cmd8.update_uids, vec!["guid-1".to_string(), "guid-2".to_string()]);
    }

    #[test]
    fn test_telemetry_payload_patch_inventory_serialization() {
        let base_metrics = SystemMetrics {
            cpu_usage_pct: 12.5,
            memory_used_mb: 4096,
            uptime_seconds: 3600,
        };

        // Tanpa patch_inventory -> field tidak muncul di JSON (skip_serializing_if)
        let payload_without = TelemetryPayload {
            agent_version: "0.9.0".to_string(),
            machine_uuid: "4C4C4544-004B-4D10-8043-B2C04F323533".to_string(),
            hostname: "PC-TEST".to_string(),
            mac_address: "AA:BB:CC:DD:EE:FF".to_string(),
            ip_address: "192.168.1.50".to_string(),
            timestamp: "2026-12-23T08:00:00Z".to_string(),
            is_full_inventory: false,
            metrics: base_metrics.clone(),
            device_spec: None,
            installed_apps: None,
            activities: Vec::new(),
            browser_visits: Vec::new(),
            rustdesk_id: None,
            rustdesk_status: None,
            patch_inventory: None,
        };
        let json_without = serde_json::to_string(&payload_without).unwrap();
        assert!(!json_without.contains("patch_inventory"));

        // Dengan patch_inventory -> field hadir sesuai kontrak Fase 9
        let payload_with = TelemetryPayload {
            patch_inventory: Some(PatchInventoryPayload {
                os_family: "windows".to_string(),
                reboot_required: false,
                command_status: "Scan succeeded: 1 pending, 0 installed".to_string(),
                pending: vec![patch_scanner::PendingPatchItem {
                    update_uid: "wua-update-id-guid".to_string(),
                    kb_article: "KB5066791".to_string(),
                    title: "2025-10 Cumulative Update".to_string(),
                    category: "Security Updates".to_string(),
                    severity: "critical".to_string(),
                    size_bytes: 432013312,
                    release_date: "2026-02-17".to_string(),
                    is_driver: false,
                    reboot_required: true,
                }],
                installed: Vec::new(),
            }),
            ..payload_without
        };
        let val = serde_json::to_value(&payload_with).unwrap();
        assert_eq!(val["patch_inventory"]["os_family"], "windows");
        assert_eq!(val["patch_inventory"]["pending"][0]["kb_article"], "KB5066791");
        assert_eq!(val["patch_inventory"]["pending"][0]["severity"], "critical");
    }

    #[test]
    fn test_server_config_get_logs_url() {
        let cfg = ServerConfig {
            url: "https://itms.domain.com/network/api/telemetry/push/".to_string(),
            agent_key: "secret".to_string(),
            logs_url: None,
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 15,
        };
        assert_eq!(cfg.get_logs_url(), "https://itms.domain.com/network/api/logs/ingest/");

        let cfg_custom = ServerConfig {
            url: "https://itms.domain.com/network/api/telemetry/push/".to_string(),
            agent_key: "secret".to_string(),
            logs_url: Some("https://custom.itms.com/api/logs/".to_string()),
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 15,
        };
        assert_eq!(cfg_custom.get_logs_url(), "https://custom.itms.com/api/logs/");
    }

    #[test]
    fn test_event_log_payload_serialization() {
        let payload = vec![
            EventLogPayloadItem {
                timestamp: "2026-10-29T13:30:00Z".to_string(),
                hostname: "SRV-DC01".to_string(),
                host_ip: "192.168.1.15".to_string(),
                machine_uuid: "4C4C4544-004B-4D10-8043-B2C04F323533".to_string(),
                event_id: 4625,
                channel: "Security".to_string(),
                severity: "WARNING".to_string(),
                provider: "Microsoft-Windows-Security-Auditing".to_string(),
                message: "An account failed to log on.".to_string(),
                details: serde_json::json!({
                    "target_user": "Administrator",
                    "status_code": "0xC000006D"
                }),
            }
        ];

        let json_str = serde_json::to_string(&payload).unwrap();
        assert!(json_str.contains("\"event_id\":4625"));
        assert!(json_str.contains("\"channel\":\"Security\""));
        assert!(json_str.contains("\"severity\":\"WARNING\""));
        assert!(json_str.contains("\"target_user\":\"Administrator\""));
    }
}
