use crate::config::ServerConfig;
use crate::hardening;
use crate::remote_support::{self, RustDeskServerConfig};
use crate::service::SERVICE_NAME;
use crate::updater::OtaUpdater;
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::os::windows::process::CommandExt;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{error, info, warn};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FlushFileBuffers, ReadFile, WriteFile, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_MESSAGE,
    PIPE_TYPE_MESSAGE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

pub const CONTROL_PIPE_NAME: &str = r"\\.\pipe\ITMSAgentControl";

/// DACL Named Pipe: HANYA NT AUTHORITY\SYSTEM (SY) dan Built-in Administrators (BA).
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlRequest {
    pub action: String,
    #[serde(default)]
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentControlStatus {
    pub version: String,
    #[serde(default)]
    pub agent_arch: String,
    pub service_state: String,
    pub sddl_locked: bool,
    pub watchdog_active: bool,
    pub maintenance_mode: bool,
    pub machine_uuid: String,
    pub server_url: String,
    pub install_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlResponse {
    pub ok: bool,
    pub message: String,
    #[serde(default)]
    pub locked_until_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<AgentControlStatus>,
    /// Status khusus untuk aksi `force_update`: `"updating"` | `"up_to_date"` | `"error"`
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_status: Option<String>,
}

/// Rate limiter anti brute-force untuk autentikasi Admin Control GUI.
/// - 3x salah -> kunci 30 detik
/// - 5x+ salah -> kunci 300 detik (5 menit)
#[derive(Debug, Default)]
pub struct AuthRateLimiter {
    failed_attempts: u32,
    locked_until: Option<Instant>,
}

impl AuthRateLimiter {
    pub fn check_locked_remaining(&mut self) -> Option<u64> {
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            if now < until {
                return Some((until - now).as_secs().max(1));
            }
            self.locked_until = None;
        }
        None
    }

    pub fn record_failure(&mut self) -> u64 {
        self.failed_attempts = self.failed_attempts.saturating_add(1);
        let lock_secs = if self.failed_attempts >= 5 {
            300
        } else if self.failed_attempts >= 3 {
            30
        } else {
            0
        };
        if lock_secs > 0 {
            self.locked_until = Some(Instant::now() + Duration::from_secs(lock_secs));
        }
        lock_secs
    }

    pub fn record_success(&mut self) {
        self.failed_attempts = 0;
        self.locked_until = None;
    }
}

pub struct ControlIpcContext {
    pub machine_uuid: String,
    pub server_url: String,
    pub server_cfg: ServerConfig,
    pub stop_signal: Arc<AtomicBool>,
    pub stop_notify: Arc<Notify>,
    pub exit_code: Arc<AtomicU32>,
    pub updater: Arc<OtaUpdater>,
    pub last_rustdesk_config: Arc<RwLock<Option<RustDeskServerConfig>>>,
    pub rustdesk_installing: Arc<AtomicBool>,
    pub runtime_handle: tokio::runtime::Handle,
    pub rate_limiter: Arc<Mutex<AuthRateLimiter>>,
}

impl ControlIpcContext {
    fn build_status(&self) -> AgentControlStatus {
        let install_path = std::env::current_exe()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        AgentControlStatus {
            version: env!("CARGO_PKG_VERSION").to_string(),
            agent_arch: std::env::consts::ARCH.to_string(),
            service_state: hardening::query_service_state(),
            sddl_locked: hardening::is_sddl_locked(),
            watchdog_active: hardening::is_watchdog_active(),
            maintenance_mode: hardening::is_maintenance_mode(),
            machine_uuid: self.machine_uuid.clone(),
            server_url: self.server_url.clone(),
            install_path,
        }
    }

    pub fn handle_request(&self, req: &ControlRequest) -> ControlResponse {
        // BACA HANYA dari cache terkunci SYSTEM-only (`C:\ProgramData\ITMS\security.dat`) hasil sync ITMS Pro.
        // JANGAN membaca agent.toml agar edit lewat Notepad oleh Local Admin tidak bisa mem-bypass Tamper Protection.
        self.handle_request_with_hash(req, hardening::load_synced_admin_password_hash())
    }

    fn handle_request_with_hash(
        &self,
        req: &ControlRequest,
        stored_hash: Option<String>,
    ) -> ControlResponse {
        let Some(stored_hash) = stored_hash else {
            return ControlResponse {
                ok: false,
                message: "Password Tamper Protection belum disinkronkan dari server ITMS Pro. Atur di menu Integrations -> Remote Support -> Agent Tamper Protection Password lalu tunggu 1 siklus heartbeat.".to_string(),
                locked_until_secs: 0,
                status: None,
                update_status: None,
            };
        };

        // Cek rate limit brute-force
        {
            let mut limiter = self.rate_limiter.lock().unwrap();
            if let Some(rem) = limiter.check_locked_remaining() {
                warn!("IPC Auth ditolak: sedang dalam masa kunci anti brute-force ({}s tersisa).", rem);
                return ControlResponse {
                    ok: false,
                    message: format!("Terlalu banyak percobaan salah. Coba lagi dalam {} detik.", rem),
                    locked_until_secs: rem,
                    status: None,
                    update_status: None,
                };
            }
        }

        // Verifikasi password hash
        if !hardening::verify_admin_password(&req.password, &stored_hash) {
            let lock_secs = {
                let mut limiter = self.rate_limiter.lock().unwrap();
                limiter.record_failure()
            };
            warn!(
                "IPC Auth GAGAL untuk aksi '{}' (lock={}s). Percobaan akses tidak sah dicatat.",
                req.action, lock_secs
            );
            let msg = if lock_secs > 0 {
                format!("Password Admin IT salah! Akses dikunci sementara selama {} detik.", lock_secs)
            } else {
                "Password Admin IT salah!".to_string()
            };
            return ControlResponse {
                ok: false,
                message: msg,
                locked_until_secs: lock_secs,
                status: None,
                update_status: None,
            };
        }

        // Password valid -> reset rate limiter
        {
            let mut limiter = self.rate_limiter.lock().unwrap();
            limiter.record_success();
        }

        match req.action.as_str() {
            "auth" | "status" => ControlResponse {
                ok: true,
                message: "Autentikasi berhasil.".to_string(),
                locked_until_secs: 0,
                status: Some(self.build_status()),
                update_status: None,
            },
            "stop_maintenance" => {
                info!("IPC: Menerima perintah STOP MAINTENANCE terotorisasi dari Admin Control GUI.");
                if let Err(e) = hardening::enter_maintenance_mode() {
                    return ControlResponse {
                        ok: false,
                        message: format!("Gagal mengaktifkan maintenance.lock: {}", e),
                        locked_until_secs: 0,
                        status: Some(self.build_status()),
                        update_status: None,
                    };
                }
                if let Err(e) = hardening::unlock_sddl() {
                    warn!("IPC stop_maintenance: gagal unlock SDDL: {}", e);
                }
                // ExitCode = 0 (clean stop) agar SCM Recovery TIDAK menyalakan ulang service
                self.exit_code.store(0, Ordering::SeqCst);
                self.stop_signal.store(true, Ordering::SeqCst);
                self.stop_notify.notify_waiters();

                ControlResponse {
                    ok: true,
                    message: "Maintenance Mode aktif (Watchdog dijeda, SDDL dibuka). Service berhenti secara bersih (ExitCode=0).".to_string(),
                    locked_until_secs: 0,
                    status: Some(self.build_status()),
                    update_status: None,
                }
            }
            "restart" => {
                info!("IPC: Menerima perintah RESTART SERVICE terotorisasi dari Admin Control GUI.");
                let _ = hardening::configure_service_recovery();
                hardening::spawn_detached_restart_helper();
                self.exit_code
                    .store(hardening::OTA_RESTART_EXIT_CODE, Ordering::SeqCst);
                self.stop_signal.store(true, Ordering::SeqCst);
                self.stop_notify.notify_waiters();

                ControlResponse {
                    ok: true,
                    message: "Restart aman dijadwalkan via Windows SCM Recovery (~3 detik).".to_string(),
                    locked_until_secs: 0,
                    status: Some(self.build_status()),
                    update_status: None,
                }
            }
            "start_relock" => {
                info!("IPC: Menerima perintah START & RE-LOCK PROTECTION dari Admin Control GUI.");
                hardening::ensure_enterprise_hardening();
                ControlResponse {
                    ok: true,
                    message: "Proteksi Enterprise (SDDL Lock, Recovery & Watchdog) aktif dan terkunci kembali.".to_string(),
                    locked_until_secs: 0,
                    status: Some(self.build_status()),
                    update_status: None,
                }
            }
            "force_update" => {
                info!("IPC: Menerima perintah FORCE UPDATE terotorisasi via Named Pipe.");
                let outcome = self.runtime_handle.block_on(self.updater.trigger_update_now(
                    &self.stop_signal,
                    &self.stop_notify,
                    &self.exit_code,
                ));
                ControlResponse {
                    ok: outcome.is_ok(),
                    message: outcome.message().to_string(),
                    locked_until_secs: 0,
                    status: Some(self.build_status()),
                    update_status: Some(outcome.status_str().to_string()),
                }
            }
            "install_rustdesk" => {
                info!("IPC: Menerima perintah INSTALL RUSTDESK terotorisasi via Named Pipe.");
                let last_cfg = self
                    .last_rustdesk_config
                    .read()
                    .ok()
                    .and_then(|g| g.clone());

                let Some(rd_cfg) = last_cfg else {
                    warn!("IPC install_rustdesk ditolak: konfigurasi RustDesk dari server ITMS belum tersedia.");
                    return ControlResponse {
                        ok: false,
                        message: "Konfigurasi RustDesk dari server ITMS belum tersedia. Tunggu 1 siklus heartbeat atau pastikan Remote Support aktif di server ITMS Pro.".to_string(),
                        locked_until_secs: 0,
                        status: Some(self.build_status()),
                        update_status: None,
                    };
                };

                if remote_support::spawn_install_rustdesk_async(
                    &self.runtime_handle,
                    self.rustdesk_installing.clone(),
                    self.server_cfg.clone(),
                    self.machine_uuid.clone(),
                    rd_cfg,
                ) {
                    info!("IPC: Handler INSTALL_RUSTDESK dijadwalkan secara asynchronous di background.");
                    ControlResponse {
                        ok: true,
                        message: "Instalasi RustDesk (INSTALL_RUSTDESK) dipicu secara asynchronous di background menggunakan konfigurasi server terakhir.".to_string(),
                        locked_until_secs: 0,
                        status: Some(self.build_status()),
                        update_status: None,
                    }
                } else {
                    info!("IPC install_rustdesk: proses instalasi RustDesk sedang berjalan di background.");
                    ControlResponse {
                        ok: true,
                        message: "Proses instalasi RustDesk sedang berjalan di background.".to_string(),
                        locked_until_secs: 0,
                        status: Some(self.build_status()),
                        update_status: None,
                    }
                }
            }
            "uninstall" => {
                info!("IPC: Menerima perintah AUTHORIZED UNINSTALL dari Admin Control GUI.");
                let _ = hardening::enter_maintenance_mode();
                let _ = hardening::remove_watchdog_task();
                let _ = hardening::unlock_sddl();

                // Jadwalkan `sc delete` terpisah setelah proses daemon berhenti
                let ps_del = format!(
                    "Start-Sleep -Seconds 2; sc.exe delete {} | Out-Null; Remove-Item -Path '{}' -Force -ErrorAction SilentlyContinue",
                    SERVICE_NAME,
                    hardening::MAINTENANCE_LOCK_PATH
                );
                let _ = Command::new("powershell.exe")
                    .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps_del])
                    .creation_flags(hardening::CREATE_NO_WINDOW | hardening::DETACHED_PROCESS)
                    .spawn();

                self.exit_code.store(0, Ordering::SeqCst);
                self.stop_signal.store(true, Ordering::SeqCst);
                self.stop_notify.notify_waiters();

                ControlResponse {
                    ok: true,
                    message: "Watchdog dihapus, SDDL dibuka, service dihentikan & dihapus dari Windows SCM.".to_string(),
                    locked_until_secs: 0,
                    status: None,
                    update_status: None,
                }
            }
            other => ControlResponse {
                ok: false,
                message: format!("Aksi IPC tidak dikenal: '{}'", other),
                locked_until_secs: 0,
                status: None,
                update_status: None,
            },
        }
    }
}

/// Menjalankan Named Pipe server `\\.\pipe\ITMSAgentControl` di dedicated OS thread.
pub fn spawn_control_ipc_server(ctx: Arc<ControlIpcContext>) {
    std::thread::Builder::new()
        .name("itms-control-ipc".to_string())
        .spawn(move || {
            info!("Named Pipe Admin Control Server aktif pada {}", CONTROL_PIPE_NAME);
            run_pipe_server_loop(ctx);
            info!("Named Pipe Admin Control Server dihentikan.");
        })
        .ok();
}

fn create_secure_pipe_instance() -> Result<HANDLE, String> {
    let pipe_name = HSTRING::from(CONTROL_PIPE_NAME);
    let sddl = HSTRING::from(PIPE_SDDL);

    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let conv = ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        );

        let handle = if conv.is_ok() {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0 as *mut c_void,
                bInheritHandle: false.into(),
            };
            let h = CreateNamedPipeW(
                PCWSTR(pipe_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                8192,
                8192,
                0,
                Some(&sa),
            );
            let _ = LocalFree(HLOCAL(sd.0));
            h
        } else {
            CreateNamedPipeW(
                PCWSTR(pipe_name.as_ptr()),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                8192,
                8192,
                0,
                None,
            )
        };

        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err("CreateNamedPipeW mengembalikan INVALID_HANDLE_VALUE".to_string());
        }
        Ok(handle)
    }
}

fn run_pipe_server_loop(ctx: Arc<ControlIpcContext>) {
    while !ctx.stop_signal.load(Ordering::Relaxed) {
        let handle = match create_secure_pipe_instance() {
            Ok(h) => h,
            Err(e) => {
                error!("Gagal membuat Named Pipe {}: {}", CONTROL_PIPE_NAME, e);
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        unsafe {
            // Tunggu koneksi client (GUI Admin)
            let connected = ConnectNamedPipe(handle, None);
            if ctx.stop_signal.load(Ordering::Relaxed) {
                let _ = CloseHandle(handle);
                break;
            }

            if connected.is_ok() || windows::Win32::Foundation::GetLastError().0 == 535 {
                // ERROR_PIPE_CONNECTED (535) berarti client sudah terhubung sebelum ConnectNamedPipe
                let mut buf = vec![0u8; 8192];
                let mut bytes_read = 0u32;
                if ReadFile(handle, Some(&mut buf), Some(&mut bytes_read), None).is_ok()
                    && bytes_read > 0
                {
                    let req_str = String::from_utf8_lossy(&buf[..bytes_read as usize]);
                    let resp = match serde_json::from_str::<ControlRequest>(req_str.trim()) {
                        Ok(req) => ctx.handle_request(&req),
                        Err(e) => ControlResponse {
                            ok: false,
                            message: format!("Format JSON IPC tidak valid: {}", e),
                            locked_until_secs: 0,
                            status: None,
                            update_status: None,
                        },
                    };

                    if let Ok(resp_json) = serde_json::to_string(&resp) {
                        let out_bytes = resp_json.as_bytes();
                        let mut written = 0u32;
                        let _ = WriteFile(handle, Some(out_bytes), Some(&mut written), None);
                        let _ = FlushFileBuffers(handle);
                    }
                }
                let _ = DisconnectNamedPipe(handle);
            }
            let _ = CloseHandle(handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_auth_rate_limiter_progressive_lockout() {
        let mut limiter = AuthRateLimiter::default();
        assert_eq!(limiter.check_locked_remaining(), None);
        assert_eq!(limiter.record_failure(), 0); // 1x
        assert_eq!(limiter.record_failure(), 0); // 2x
        assert_eq!(limiter.record_failure(), 30); // 3x -> 30s
        assert!(limiter.check_locked_remaining().is_some());
        assert_eq!(limiter.record_failure(), 30); // 4x -> 30s
        assert_eq!(limiter.record_failure(), 300); // 5x -> 5 menit

        limiter.record_success();
        assert_eq!(limiter.check_locked_remaining(), None);
        assert_eq!(limiter.record_failure(), 0);
    }

    fn build_test_ipc_ctx(
        server_url: &str,
        rt_handle: tokio::runtime::Handle,
        last_rd_cfg: Option<RustDeskServerConfig>,
    ) -> ControlIpcContext {
        let server_cfg = ServerConfig {
            url: server_url.to_string(),
            agent_key: "test-key".to_string(),
            logs_url: None,
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 5,
        };
        let updater = Arc::new(OtaUpdater::new(
            server_cfg.clone(),
            "TEST-UUID-1234".to_string(),
            3600,
        ));
        ControlIpcContext {
            machine_uuid: "TEST-UUID-1234".to_string(),
            server_url: server_url.to_string(),
            server_cfg,
            stop_signal: Arc::new(AtomicBool::new(false)),
            stop_notify: Arc::new(Notify::new()),
            exit_code: Arc::new(AtomicU32::new(0)),
            updater,
            last_rustdesk_config: Arc::new(RwLock::new(last_rd_cfg)),
            rustdesk_installing: Arc::new(AtomicBool::new(false)),
            runtime_handle: rt_handle,
            rate_limiter: Arc::new(Mutex::new(AuthRateLimiter::default())),
        }
    }

    #[test]
    fn test_force_update_and_install_rustdesk_require_valid_password() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ctx = build_test_ipc_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
            None,
        );
        let valid_hash = hardening::hash_admin_password("SuperSecret#2026");

        for action in ["force_update", "install_rustdesk"] {
            let req = ControlRequest {
                action: action.to_string(),
                password: "WrongPassword!".to_string(),
            };
            let resp = ctx.handle_request_with_hash(&req, Some(valid_hash.clone()));
            assert!(!resp.ok, "Aksi '{}' wajib menolak password salah", action);
            assert!(resp.update_status.is_none());
        }
    }

    #[test]
    fn test_force_update_returns_updating_up_to_date_and_error() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let valid_pw = "SuperSecret#2026";
        let valid_hash = hardening::hash_admin_password(valid_pw);

        // 1. Status "updating" ketika proses OTA sudah sedang berjalan
        let ctx_busy = build_test_ipc_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
            None,
        );
        ctx_busy.updater.set_updating_for_test(true);
        let resp_updating = ctx_busy.handle_request_with_hash(
            &ControlRequest {
                action: "force_update".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash.clone()),
        );
        assert!(resp_updating.ok);
        assert_eq!(resp_updating.update_status.as_deref(), Some("updating"));
        let json_updating = serde_json::to_string(&resp_updating).unwrap();
        assert!(json_updating.contains("\"update_status\":\"updating\""));
        ctx_busy.updater.set_updating_for_test(false);

        // 2. Status "error" ketika server tidak dapat dijangkau
        let resp_err = ctx_busy.handle_request_with_hash(
            &ControlRequest {
                action: "force_update".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash.clone()),
        );
        assert!(!resp_err.ok);
        assert_eq!(resp_err.update_status.as_deref(), Some("error"));

        // 3. Status "up_to_date" dari mock HTTP server lokal yang merespons {"has_release": false}
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                let body = r#"{"has_release":false}"#;
                let http_resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(http_resp.as_bytes()).await;
            }
        });

        let mock_url = format!("http://{}/network/api/telemetry/push/", addr);
        let ctx_ok = build_test_ipc_ctx(&mock_url, rt.handle().clone(), None);
        let resp_up_to_date = ctx_ok.handle_request_with_hash(
            &ControlRequest {
                action: "force_update".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash),
        );
        assert!(resp_up_to_date.ok);
        assert_eq!(resp_up_to_date.update_status.as_deref(), Some("up_to_date"));
        let json_up_to_date = serde_json::to_string(&resp_up_to_date).unwrap();
        assert!(json_up_to_date.contains("\"update_status\":\"up_to_date\""));
    }

    #[test]
    fn test_install_rustdesk_ipc_action_states() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let valid_pw = "SuperSecret#2026";
        let valid_hash = hardening::hash_admin_password(valid_pw);

        // 1. Belum ada konfigurasi server terakhir -> gagal dengan pesan jelas
        let ctx_no_cfg = build_test_ipc_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
            None,
        );
        let resp_no_cfg = ctx_no_cfg.handle_request_with_hash(
            &ControlRequest {
                action: "install_rustdesk".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash.clone()),
        );
        assert!(!resp_no_cfg.ok);
        assert!(resp_no_cfg.message.contains("belum tersedia"));

        // 2. Konfigurasi tersedia & sedang berjalan -> idempoten (anti double-install)
        let sample_rd = RustDeskServerConfig {
            enabled: true,
            id_server: "remote.example.test".to_string(),
            relay_server: "remote.example.test".to_string(),
            public_key: "PUBKEY==".to_string(),
            default_policy: "attended".to_string(),
            remote_policy: "attended".to_string(),
            unattended_password: String::new(),
            harden_rustdesk_service: false,
            installer_download_url: String::new(),
            installer_sha256: String::new(),
        };
        let ctx_with_cfg = build_test_ipc_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
            Some(sample_rd),
        );
        ctx_with_cfg.rustdesk_installing.store(true, Ordering::SeqCst);
        let resp_running = ctx_with_cfg.handle_request_with_hash(
            &ControlRequest {
                action: "install_rustdesk".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash.clone()),
        );
        assert!(resp_running.ok);
        assert!(resp_running.message.contains("sedang berjalan"));

        // 3. Konfigurasi tersedia & idle -> langsung memicu secara asynchronous
        ctx_with_cfg.rustdesk_installing.store(false, Ordering::SeqCst);
        let resp_started = ctx_with_cfg.handle_request_with_hash(
            &ControlRequest {
                action: "install_rustdesk".to_string(),
                password: valid_pw.to_string(),
            },
            Some(valid_hash),
        );
        assert!(resp_started.ok);
        assert!(resp_started.message.contains("asynchronous"));

        // 4. Status menyertakan agent_arch sesuai std::env::consts::ARCH
        let resp_status = ctx_with_cfg.handle_request_with_hash(
            &ControlRequest {
                action: "status".to_string(),
                password: valid_pw.to_string(),
            },
            Some(hardening::hash_admin_password(valid_pw)),
        );
        assert!(resp_status.ok);
        let st = resp_status.status.expect("status harus ada");
        assert_eq!(st.agent_arch, std::env::consts::ARCH);
        assert_eq!(st.version, env!("CARGO_PKG_VERSION"));
    }
}
