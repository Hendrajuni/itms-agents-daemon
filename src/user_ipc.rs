use crate::browser_policy;
use crate::config::ServerConfig;
use crate::control_ipc::AuthRateLimiter;
use crate::hardening;
use crate::remote_support;
use crate::updater::current_agent_arch;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_MORE_DATA, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
};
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

pub const USER_PIPE_NAME: &str = r"\\.\pipe\ITMSAgentUser";

/// DACL Named Pipe Khusus Agent Tray:
/// - NT AUTHORITY\SYSTEM (SY): Full Control
/// - Built-in Administrators (BA): Full Control
/// - Authenticated Users (S-1-5-11): Generic Read + Generic Write (agar user standar non-admin bisa berkomunikasi)
const USER_PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;S-1-5-11)";

/// Cooldown lokal untuk setiap jenis aksi `run_quick_fix` (detik).
pub const QUICK_FIX_COOLDOWN_SECS: u64 = 30;

/// Batas ukuran payload request pada pipe `ITMSAgentUser` (4 MB, cukup untuk screenshot base64).
const MAX_USER_PIPE_REQUEST_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UserIpcRequest {
    pub action: String,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub screenshot_base64: Option<String>,
    #[serde(default)]
    pub logged_in_user: Option<String>,
    #[serde(default)]
    pub fix_type: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub duration_mins: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicAgentInfo {
    pub version: String,
    pub agent_arch: String,
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub rustdesk_id: Option<String>,
    pub server_connected: bool,
    pub lockdown_active: bool,
    pub temp_unlock_remaining_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserIpcResponse {
    pub ok: bool,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locked_until_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cooldown_remaining_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
}

impl UserIpcResponse {
    fn error(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            message: message.into(),
            data: None,
            remaining_secs: None,
            locked_until_secs: None,
            cooldown_remaining_secs: None,
            status_code: None,
        }
    }
}

/// Cooldown tracker per `fix_type` untuk `run_quick_fix`.
#[derive(Debug, Default)]
pub struct QuickFixCooldown {
    last_run: HashMap<String, Instant>,
}

impl QuickFixCooldown {
    /// Memeriksa apakah `fix_type` sedang dalam masa cooldown.
    /// Jika sudah bebas, menandai waktu eksekusi sekarang dan mengembalikan `Ok(())`.
    /// Jika masih cooldown, mengembalikan `Err(remaining_secs)`.
    pub fn check_and_mark(&mut self, fix_type: &str, cooldown_secs: u64) -> Result<(), u64> {
        let now = Instant::now();
        if let Some(prev) = self.last_run.get(fix_type) {
            let elapsed = now.saturating_duration_since(*prev);
            let cd = Duration::from_secs(cooldown_secs);
            if elapsed < cd {
                let rem = (cd - elapsed).as_secs().max(1);
                return Err(rem);
            }
        }
        self.last_run.insert(fix_type.to_string(), now);
        Ok(())
    }
}

pub struct UserIpcContext {
    pub machine_uuid: String,
    pub hostname: String,
    pub ip_address: String,
    pub mac_address: String,
    pub os_info: String,
    pub server_cfg: ServerConfig,
    pub server_connected: Arc<AtomicBool>,
    pub stop_signal: Arc<AtomicBool>,
    pub runtime_handle: tokio::runtime::Handle,
    pub rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    pub quick_fix_cooldown: Mutex<QuickFixCooldown>,
    pub http_client: reqwest::Client,
}

impl UserIpcContext {
    pub fn new(
        machine_uuid: String,
        hostname: String,
        ip_address: String,
        mac_address: String,
        os_info: String,
        server_cfg: ServerConfig,
        server_connected: Arc<AtomicBool>,
        stop_signal: Arc<AtomicBool>,
        runtime_handle: tokio::runtime::Handle,
        rate_limiter: Arc<Mutex<AuthRateLimiter>>,
    ) -> Self {
        let timeout = Duration::from_secs(server_cfg.request_timeout_secs.max(15));
        let http_client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            machine_uuid,
            hostname,
            ip_address,
            mac_address,
            os_info,
            server_cfg,
            server_connected,
            stop_signal,
            runtime_handle,
            rate_limiter,
            quick_fix_cooldown: Mutex::new(QuickFixCooldown::default()),
            http_client,
        }
    }

    /// Menangani request JSON pada Named Pipe `\\.\pipe\ITMSAgentUser`.
    /// HANYA 5 aksi whitelist yang diizinkan; semua aksi admin/ilegal langsung ditolak.
    pub fn handle_request(&self, req: &UserIpcRequest) -> UserIpcResponse {
        match req.action.trim() {
            "get_public_info" => self.handle_get_public_info(),
            "submit_call_it" => self.handle_submit_call_it(req),
            "run_quick_fix" => self.handle_run_quick_fix_with_runner(req, execute_quick_fix),
            "temp_unlock_tools" => self.handle_temp_unlock_with_hash_and_fn(
                req,
                hardening::load_synced_admin_password_hash(),
                browser_policy::temporarily_unlock_user_tools,
            ),
            "relock_tools" => self.handle_relock_tools(),
            other => {
                warn!(
                    "ITMSAgentUser menolak aksi ilegal/tidak diizinkan: '{}'",
                    other
                );
                UserIpcResponse::error(format!(
                    "Aksi '{}' tidak diizinkan pada Named Pipe ITMSAgentUser.",
                    other
                ))
            }
        }
    }

    fn handle_get_public_info(&self) -> UserIpcResponse {
        let rd_status = remote_support::collect_rustdesk_status();
        let (lockdown_active, temp_unlock_remaining_secs) = browser_policy::get_lockdown_status();
        let info = PublicAgentInfo {
            version: env!("CARGO_PKG_VERSION").to_string(),
            agent_arch: current_agent_arch().to_string(),
            hostname: self.hostname.clone(),
            ip_address: self.ip_address.clone(),
            mac_address: self.mac_address.clone(),
            rustdesk_id: rd_status.rustdesk_id,
            server_connected: self.server_connected.load(Ordering::Relaxed),
            lockdown_active,
            temp_unlock_remaining_secs,
        };
        UserIpcResponse {
            ok: true,
            message: "OK".to_string(),
            data: serde_json::to_value(info).ok(),
            remaining_secs: None,
            locked_until_secs: None,
            cooldown_remaining_secs: None,
            status_code: None,
        }
    }

    fn handle_submit_call_it(&self, req: &UserIpcRequest) -> UserIpcResponse {
        let category = req.category.as_deref().unwrap_or("").trim();
        let description = req.description.as_deref().unwrap_or("").trim();
        if category.is_empty() || description.is_empty() {
            return UserIpcResponse::error(
                "Field 'category' dan 'description' wajib diisi untuk submit_call_it.",
            );
        }

        let rd_status = remote_support::collect_rustdesk_status();
        let mut payload = serde_json::json!({
            "machine_uuid": self.machine_uuid,
            "hostname": self.hostname,
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "rustdesk_id": rd_status.rustdesk_id,
            "os_info": self.os_info,
            "category": category,
            "description": description,
        });

        if let Some(obj) = payload.as_object_mut() {
            if let Some(title) = req.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                obj.insert("title".to_string(), serde_json::json!(title));
            }
            if let Some(ss) = req
                .screenshot_base64
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                obj.insert("screenshot_base64".to_string(), serde_json::json!(ss));
            }
            if let Some(user) = req
                .logged_in_user
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                obj.insert("logged_in_user".to_string(), serde_json::json!(user));
            }
        }

        let url = self.server_cfg.get_call_it_url();
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Ok(key_val) = HeaderValue::from_str(&self.server_cfg.agent_key) {
            headers.insert("X-ITMS-Agent-Key", key_val);
        }
        if let Ok(uuid_val) = HeaderValue::from_str(&self.machine_uuid) {
            headers.insert("X-Machine-UUID", uuid_val);
        }
        headers.insert("X-Agent-Arch", HeaderValue::from_static(current_agent_arch()));

        let client = self.http_client.clone();
        let result = self.runtime_handle.block_on(async move {
            client.post(&url).headers(headers).json(&payload).send().await
        });

        match result {
            Ok(resp) => {
                let status = resp.status();
                let status_u16 = status.as_u16();
                let body_text = self
                    .runtime_handle
                    .block_on(async move { resp.text().await.unwrap_or_default() });
                let parsed_json: Option<serde_json::Value> = serde_json::from_str(&body_text).ok();

                let msg = parsed_json
                    .as_ref()
                    .and_then(|v| {
                        v.get("message")
                            .or_else(|| v.get("detail"))
                            .or_else(|| v.get("error"))
                            .and_then(|m| m.as_str())
                    })
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| {
                        if status.is_success() {
                            "Tiket Call IT berhasil dikirim.".to_string()
                        } else {
                            format!("Server merespons HTTP {}", status_u16)
                        }
                    });

                UserIpcResponse {
                    ok: status.is_success(),
                    message: msg,
                    data: parsed_json.or_else(|| {
                        if body_text.is_empty() {
                            None
                        } else {
                            Some(serde_json::json!({ "raw": body_text }))
                        }
                    }),
                    remaining_secs: None,
                    locked_until_secs: None,
                    cooldown_remaining_secs: None,
                    status_code: Some(status_u16),
                }
            }
            Err(e) => {
                warn!("submit_call_it gagal menghubungi server ITMS: {}", e);
                UserIpcResponse::error(format!("Gagal menghubungi server ITMS: {}", e))
            }
        }
    }

    pub(crate) fn handle_run_quick_fix_with_runner<F>(
        &self,
        req: &UserIpcRequest,
        runner: F,
    ) -> UserIpcResponse
    where
        F: FnOnce(&str) -> Result<serde_json::Value, String>,
    {
        let fix_type = req.fix_type.as_deref().unwrap_or("").trim();
        if fix_type != "restart_spooler" && fix_type != "flush_dns_renew" {
            return UserIpcResponse::error(format!(
                "Tipe Quick Fix tidak dikenal: '{}'. Didukung: 'restart_spooler', 'flush_dns_renew'.",
                fix_type
            ));
        }

        // Cek cooldown lokal 30 detik per aksi
        {
            let mut cd = self.quick_fix_cooldown.lock().unwrap();
            if let Err(rem) = cd.check_and_mark(fix_type, QUICK_FIX_COOLDOWN_SECS) {
                return UserIpcResponse {
                    ok: false,
                    message: format!(
                        "Quick Fix '{}' sedang dalam cooldown. Coba lagi dalam {} detik.",
                        fix_type, rem
                    ),
                    data: None,
                    remaining_secs: None,
                    locked_until_secs: None,
                    cooldown_remaining_secs: Some(rem),
                    status_code: None,
                };
            }
        }

        info!("ITMSAgentUser: Menjalankan Quick Fix '{}'...", fix_type);
        match runner(fix_type) {
            Ok(data) => UserIpcResponse {
                ok: true,
                message: format!("Quick Fix '{}' berhasil dijalankan.", fix_type),
                data: Some(data),
                remaining_secs: None,
                locked_until_secs: None,
                cooldown_remaining_secs: None,
                status_code: None,
            },
            Err(e) => UserIpcResponse::error(format!("Quick Fix '{}' gagal: {}", fix_type, e)),
        }
    }

    pub(crate) fn handle_temp_unlock_with_hash_and_fn<F>(
        &self,
        req: &UserIpcRequest,
        stored_hash: Option<String>,
        unlock_fn: F,
    ) -> UserIpcResponse
    where
        F: FnOnce(u64) -> u64,
    {
        let Some(stored_hash) = stored_hash else {
            return UserIpcResponse::error(
                "Password Tamper Protection belum disinkronkan dari server ITMS Pro.",
            );
        };

        // Cek rate limit brute-force (menggunakan AuthRateLimiter yang sama dengan control_ipc)
        {
            let mut limiter = self.rate_limiter.lock().unwrap();
            if let Some(rem) = limiter.check_locked_remaining() {
                warn!(
                    "ITMSAgentUser temp_unlock_tools ditolak: sedang dalam masa kunci anti brute-force ({}s tersisa).",
                    rem
                );
                return UserIpcResponse {
                    ok: false,
                    message: format!(
                        "Terlalu banyak percobaan salah. Coba lagi dalam {} detik.",
                        rem
                    ),
                    data: None,
                    remaining_secs: None,
                    locked_until_secs: Some(rem),
                    cooldown_remaining_secs: None,
                    status_code: None,
                };
            }
        }

        let password = req.password.as_deref().unwrap_or("");
        if !hardening::verify_admin_password(password, &stored_hash) {
            let lock_secs = {
                let mut limiter = self.rate_limiter.lock().unwrap();
                limiter.record_failure()
            };
            warn!(
                "ITMSAgentUser temp_unlock_tools auth GAGAL (lock={}s).",
                lock_secs
            );
            let msg = if lock_secs > 0 {
                format!(
                    "Password Admin IT salah! Akses dikunci sementara selama {} detik.",
                    lock_secs
                )
            } else {
                "Password Admin IT salah!".to_string()
            };
            return UserIpcResponse {
                ok: false,
                message: msg,
                data: None,
                remaining_secs: None,
                locked_until_secs: if lock_secs > 0 { Some(lock_secs) } else { None },
                cooldown_remaining_secs: None,
                status_code: None,
            };
        }

        // Password valid -> reset rate limiter
        {
            let mut limiter = self.rate_limiter.lock().unwrap();
            limiter.record_success();
        }

        let requested_mins = req.duration_mins.unwrap_or(browser_policy::MIN_TEMP_UNLOCK_MINS);
        let clamped_mins = browser_policy::clamp_temp_unlock_mins(requested_mins);
        let remaining_secs = unlock_fn(clamped_mins);

        UserIpcResponse {
            ok: true,
            message: format!(
                "IT Temporary Unlock aktif selama {} menit (Auto Re-Lock otomatis).",
                clamped_mins
            ),
            data: Some(serde_json::json!({
                "duration_mins": clamped_mins,
                "remaining_secs": remaining_secs,
            })),
            remaining_secs: Some(remaining_secs),
            locked_until_secs: None,
            cooldown_remaining_secs: None,
            status_code: None,
        }
    }

    fn handle_relock_tools(&self) -> UserIpcResponse {
        let active = browser_policy::relock_user_tools_now();
        UserIpcResponse {
            ok: true,
            message: if active {
                "User tools berhasil dikunci kembali secara instan.".to_string()
            } else {
                "Temporary unlock dibatalkan (enforce_user_lockdown=false).".to_string()
            },
            data: Some(serde_json::json!({
                "lockdown_active": active,
                "temp_unlock_remaining_secs": 0,
            })),
            remaining_secs: Some(0),
            locked_until_secs: None,
            cooldown_remaining_secs: None,
            status_code: None,
        }
    }
}

/// Eksekutor nyata untuk Quick Fix (`restart_spooler` & `flush_dns_renew`) via LocalSystem.
fn execute_quick_fix(fix_type: &str) -> Result<serde_json::Value, String> {
    match fix_type {
        "restart_spooler" => {
            // 1. Stop service Spooler
            let _ = Command::new("sc.exe")
                .args(["stop", "Spooler"])
                .creation_flags(hardening::CREATE_NO_WINDOW)
                .output();

            // Tunggu hingga berhenti (maks 5 detik)
            for _ in 0..10 {
                let q = Command::new("sc.exe")
                    .args(["query", "Spooler"])
                    .creation_flags(hardening::CREATE_NO_WINDOW)
                    .output();
                if let Ok(out) = q {
                    let s = String::from_utf8_lossy(&out.stdout);
                    if s.contains("STOPPED") {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(500));
            }

            // 2. Best-effort bersihkan file .SHD / .SPL macet di C:\Windows\System32\spool\PRINTERS
            let mut cleared_files = 0usize;
            let printers_dir = Path::new(r"C:\Windows\System32\spool\PRINTERS");
            if let Ok(entries) = fs::read_dir(printers_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
                        if ext.eq_ignore_ascii_case("shd") || ext.eq_ignore_ascii_case("spl") {
                            if fs::remove_file(&path).is_ok() {
                                cleared_files += 1;
                            }
                        }
                    }
                }
            }

            // 3. Start kembali service Spooler
            let start_out = Command::new("sc.exe")
                .args(["start", "Spooler"])
                .creation_flags(hardening::CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Gagal menjalankan sc start Spooler: {}", e))?;

            let start_stdout = String::from_utf8_lossy(&start_out.stdout);
            // Exit code 1056 = already running, anggap sukses
            let started = start_out.status.success() || start_stdout.contains("1056");
            if !started {
                return Err(format!("sc start Spooler gagal: {}", start_stdout.trim()));
            }

            Ok(serde_json::json!({
                "fix_type": "restart_spooler",
                "cleared_files": cleared_files,
                "spooler_started": started,
            }))
        }
        "flush_dns_renew" => {
            let flush = Command::new("ipconfig.exe")
                .args(["/flushdns"])
                .creation_flags(hardening::CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Gagal menjalankan ipconfig /flushdns: {}", e))?;

            let renew = Command::new("ipconfig.exe")
                .args(["/renew"])
                .creation_flags(hardening::CREATE_NO_WINDOW)
                .output()
                .map_err(|e| format!("Gagal menjalankan ipconfig /renew: {}", e))?;

            Ok(serde_json::json!({
                "fix_type": "flush_dns_renew",
                "flushdns_ok": flush.status.success(),
                "renew_ok": renew.status.success(),
            }))
        }
        other => Err(format!("Tipe Quick Fix tidak dikenal: {}", other)),
    }
}

/// Menjalankan Named Pipe server `\\.\pipe\ITMSAgentUser` di dedicated OS thread.
pub fn spawn_user_ipc_server(ctx: Arc<UserIpcContext>) {
    std::thread::Builder::new()
        .name("itms-user-ipc".to_string())
        .spawn(move || {
            info!(
                "Named Pipe User Tray Server aktif pada {} (Authenticated Users S-1-5-11 diizinkan).",
                USER_PIPE_NAME
            );
            run_user_pipe_server_loop(ctx);
            info!("Named Pipe User Tray Server dihentikan.");
        })
        .ok();
}

fn create_user_pipe_instance() -> Result<HANDLE, String> {
    let pipe_name = HSTRING::from(USER_PIPE_NAME);
    let sddl = HSTRING::from(USER_PIPE_SDDL);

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
                65536,
                65536,
                0,
                Some(&sa),
            );
            let _ = LocalFree(HLOCAL(sd.0));
            h
        } else {
            return Err(
                "Gagal mengonversi SDDL DACL untuk ITMSAgentUser; pipe tidak dibuat demi keamanan."
                    .to_string(),
            );
        };

        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            return Err("CreateNamedPipeW mengembalikan INVALID_HANDLE_VALUE".to_string());
        }
        Ok(handle)
    }
}

/// Membaca satu pesan penuh dari Named Pipe (mendukung multi-chunk `ERROR_MORE_DATA` hingga 4 MB).
unsafe fn read_full_pipe_message(handle: HANDLE) -> Result<Vec<u8>, String> {
    let mut message = Vec::new();
    let mut chunk = vec![0u8; 65536];

    loop {
        let mut bytes_read = 0u32;
        let res = ReadFile(handle, Some(&mut chunk), Some(&mut bytes_read), None);
        if bytes_read > 0 {
            if message.len().saturating_add(bytes_read as usize) > MAX_USER_PIPE_REQUEST_BYTES {
                return Err("Payload request melebihi batas maksimum 4 MB.".to_string());
            }
            message.extend_from_slice(&chunk[..bytes_read as usize]);
        }

        match res {
            Ok(()) => break,
            Err(_) => {
                if GetLastError() == ERROR_MORE_DATA {
                    continue;
                }
                if !message.is_empty() {
                    break;
                }
                return Err("Gagal membaca pesan dari Named Pipe.".to_string());
            }
        }
    }

    Ok(message)
}

fn run_user_pipe_server_loop(ctx: Arc<UserIpcContext>) {
    while !ctx.stop_signal.load(Ordering::Relaxed) {
        let handle = match create_user_pipe_instance() {
            Ok(h) => h,
            Err(e) => {
                error!("Gagal membuat Named Pipe {}: {}", USER_PIPE_NAME, e);
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
        };

        unsafe {
            let connected = ConnectNamedPipe(handle, None);
            if ctx.stop_signal.load(Ordering::Relaxed) {
                let _ = CloseHandle(handle);
                break;
            }

            if connected.is_ok() || GetLastError().0 == 535 {
                let resp = match read_full_pipe_message(handle) {
                    Ok(raw) if !raw.is_empty() => {
                        let req_str = String::from_utf8_lossy(&raw);
                        match serde_json::from_str::<UserIpcRequest>(req_str.trim()) {
                            Ok(req) => ctx.handle_request(&req),
                            Err(e) => UserIpcResponse::error(format!(
                                "Format JSON ITMSAgentUser tidak valid: {}",
                                e
                            )),
                        }
                    }
                    Ok(_) => UserIpcResponse::error("Payload request kosong."),
                    Err(e) => UserIpcResponse::error(e),
                };

                if let Ok(resp_json) = serde_json::to_string(&resp) {
                    let out_bytes = resp_json.as_bytes();
                    let mut offset = 0usize;
                    while offset < out_bytes.len() {
                        let mut written = 0u32;
                        if WriteFile(
                            handle,
                            Some(&out_bytes[offset..]),
                            Some(&mut written),
                            None,
                        )
                        .is_err()
                            || written == 0
                        {
                            break;
                        }
                        offset += written as usize;
                    }
                    let _ = FlushFileBuffers(handle);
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

    fn build_test_user_ctx(
        server_url: &str,
        rt_handle: tokio::runtime::Handle,
    ) -> UserIpcContext {
        let server_cfg = ServerConfig {
            url: server_url.to_string(),
            agent_key: "super-secret-agent-key-must-never-leak".to_string(),
            logs_url: None,
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 5,
        };
        UserIpcContext::new(
            "TEST-UUID-USER-001".to_string(),
            "PC-FINANCE-01".to_string(),
            "192.168.10.25".to_string(),
            "AA:BB:CC:DD:EE:FF".to_string(),
            "Windows 10 Pro 22H2 (x86_64)".to_string(),
            server_cfg,
            Arc::new(AtomicBool::new(true)),
            Arc::new(AtomicBool::new(false)),
            rt_handle,
            Arc::new(Mutex::new(AuthRateLimiter::default())),
        )
    }

    #[test]
    fn test_user_ipc_rejects_illegal_admin_actions_and_never_leaks_secret() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ctx = build_test_user_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
        );

        let illegal_actions = [
            "stop_maintenance",
            "uninstall",
            "restart",
            "start_relock",
            "force_update",
            "install_rustdesk",
            "auth",
            "status",
            "get_config",
            "modify_agent_toml",
        ];

        for action in illegal_actions {
            let req_json = format!(r#"{{"action":"{}"}}"#, action);
            let req: UserIpcRequest = serde_json::from_str(&req_json).unwrap();
            let resp = ctx.handle_request(&req);
            assert!(
                !resp.ok,
                "Aksi ilegal '{}' WAJIB ditolak pada ITMSAgentUser",
                action
            );
            let serialized = serde_json::to_string(&resp).unwrap();
            assert!(!serialized.contains("super-secret-agent-key-must-never-leak"));
        }

        // get_public_info sukses dan tidak pernah membocorkan agent_key
        let info_req: UserIpcRequest =
            serde_json::from_str(r#"{"action":"get_public_info"}"#).unwrap();
        let info_resp = ctx.handle_request(&info_req);
        assert!(info_resp.ok);
        let serialized = serde_json::to_string(&info_resp).unwrap();
        assert!(!serialized.contains("super-secret-agent-key-must-never-leak"));
        let data = info_resp.data.expect("data harus ada");
        assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(data["agent_arch"], std::env::consts::ARCH);
        assert_eq!(data["hostname"], "PC-FINANCE-01");
        assert_eq!(data["ip_address"], "192.168.10.25");
        assert_eq!(data["mac_address"], "AA:BB:CC:DD:EE:FF");
        assert_eq!(data["server_connected"], true);
    }

    #[test]
    fn test_temp_unlock_tools_rate_limit_and_clamping() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ctx = build_test_user_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
        );
        let valid_pw = "AdminIT#2026!";
        let valid_hash = hardening::hash_admin_password(valid_pw);

        // 3x salah -> terkunci 30 detik
        for attempt in 1..=3 {
            let req = UserIpcRequest {
                action: "temp_unlock_tools".to_string(),
                password: Some("WrongPassword".to_string()),
                duration_mins: Some(15),
                ..Default::default()
            };
            let resp =
                ctx.handle_temp_unlock_with_hash_and_fn(&req, Some(valid_hash.clone()), |m| m * 60);
            assert!(!resp.ok);
            if attempt < 3 {
                assert!(resp.locked_until_secs.is_none());
            } else {
                assert_eq!(resp.locked_until_secs, Some(30));
            }
        }

        // Percobaan ke-4 dengan password BENAR tetap ditolak karena rate-limit aktif!
        let req_locked = UserIpcRequest {
            action: "temp_unlock_tools".to_string(),
            password: Some(valid_pw.to_string()),
            duration_mins: Some(30),
            ..Default::default()
        };
        let resp_locked = ctx.handle_temp_unlock_with_hash_and_fn(
            &req_locked,
            Some(valid_hash.clone()),
            |m| m * 60,
        );
        assert!(!resp_locked.ok);
        assert!(resp_locked.locked_until_secs.unwrap_or(0) > 0);

        // Context baru -> uji validasi sukses & clamping 5..=120 menit
        let ctx2 = build_test_user_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
        );
        let req_too_low = UserIpcRequest {
            action: "temp_unlock_tools".to_string(),
            password: Some(valid_pw.to_string()),
            duration_mins: Some(1),
            ..Default::default()
        };
        let resp_low = ctx2.handle_temp_unlock_with_hash_and_fn(
            &req_too_low,
            Some(valid_hash.clone()),
            |m| m * 60,
        );
        assert!(resp_low.ok);
        assert_eq!(resp_low.remaining_secs, Some(300)); // clamped to 5 mins

        let req_too_high = UserIpcRequest {
            action: "temp_unlock_tools".to_string(),
            password: Some(valid_pw.to_string()),
            duration_mins: Some(500),
            ..Default::default()
        };
        let resp_high = ctx2.handle_temp_unlock_with_hash_and_fn(
            &req_too_high,
            Some(valid_hash),
            |m| m * 60,
        );
        assert!(resp_high.ok);
        assert_eq!(resp_high.remaining_secs, Some(7200)); // clamped to 120 mins
    }

    #[test]
    fn test_run_quick_fix_cooldown_and_validation() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let ctx = build_test_user_ctx(
            "http://127.0.0.1:1/network/api/telemetry/push/",
            rt.handle().clone(),
        );

        // Tipe tidak dikenal ditolak
        let bad_req = UserIpcRequest {
            action: "run_quick_fix".to_string(),
            fix_type: Some("format_c_drive".to_string()),
            ..Default::default()
        };
        let bad_resp = ctx.handle_run_quick_fix_with_runner(&bad_req, |_| {
            panic!("runner tidak boleh dipanggil untuk fix_type ilegal")
        });
        assert!(!bad_resp.ok);

        // Eksekusi pertama restart_spooler sukses
        let spooler_req = UserIpcRequest {
            action: "run_quick_fix".to_string(),
            fix_type: Some("restart_spooler".to_string()),
            ..Default::default()
        };
        let first = ctx.handle_run_quick_fix_with_runner(&spooler_req, |ft| {
            Ok(serde_json::json!({ "fix_type": ft, "cleared_files": 2 }))
        });
        assert!(first.ok);
        assert!(first.cooldown_remaining_secs.is_none());

        // Eksekusi kedua langsung dalam 30 detik ditolak oleh cooldown
        let second = ctx.handle_run_quick_fix_with_runner(&spooler_req, |_| {
            panic!("runner tidak boleh dipanggil saat cooldown aktif")
        });
        assert!(!second.ok);
        assert!(second.cooldown_remaining_secs.unwrap_or(0) >= 1);

        // Aksi lain (flush_dns_renew) memiliki slot cooldown independen -> langsung sukses!
        let dns_req = UserIpcRequest {
            action: "run_quick_fix".to_string(),
            fix_type: Some("flush_dns_renew".to_string()),
            ..Default::default()
        };
        let dns_resp = ctx.handle_run_quick_fix_with_runner(&dns_req, |ft| {
            Ok(serde_json::json!({ "fix_type": ft, "flushdns_ok": true, "renew_ok": true }))
        });
        assert!(dns_resp.ok);
    }

    #[test]
    fn test_submit_call_it_forwards_backend_response_and_429() {
        let rt = tokio::runtime::Runtime::new().unwrap();

        // 1. Mock server merespons 201 Created dengan ticket_code
        let listener = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr = listener.local_addr().unwrap();
        rt.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let raw_req = String::from_utf8_lossy(&buf[..n]);
                assert!(raw_req.contains("POST /network/api/agent/call-it/"));
                assert!(raw_req.to_lowercase().contains("x-itms-agent-key:"));
                assert!(raw_req.to_lowercase().contains("x-agent-arch:"));
                let body = r#"{"ticket_code":"TKT-2026-0099","ticket_id":99,"message":"Tiket dibuat","whatsapp_notified":true}"#;
                let resp = format!(
                    "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mock_url = format!("http://{}/network/api/telemetry/push/", addr);
        let ctx = build_test_user_ctx(&mock_url, rt.handle().clone());
        let req: UserIpcRequest = serde_json::from_str(
            r#"{"action":"submit_call_it","category":"printer","description":"Printer macet","title":"Printer Finance","logged_in_user":"budi"}"#,
        )
        .unwrap();
        let resp = ctx.handle_request(&req);
        assert!(resp.ok);
        assert_eq!(resp.status_code, Some(201));
        let data = resp.data.expect("data harus ada");
        assert_eq!(data["ticket_code"], "TKT-2026-0099");
        assert_eq!(data["whatsapp_notified"], true);

        // 2. Mock server merespons 429 cooldown_active
        let listener_429 = rt
            .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
            .unwrap();
        let addr_429 = listener_429.local_addr().unwrap();
        rt.spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            if let Ok((mut socket, _)) = listener_429.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let body = r#"{"error":"cooldown_active","message":"Tunggu 5 menit sebelum kirim tiket lagi."}"#;
                let resp = format!(
                    "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mock_url_429 = format!("http://{}/network/api/telemetry/push/", addr_429);
        let ctx_429 = build_test_user_ctx(&mock_url_429, rt.handle().clone());
        let resp_429 = ctx_429.handle_request(&req);
        assert!(!resp_429.ok);
        assert_eq!(resp_429.status_code, Some(429));
        let data_429 = resp_429.data.expect("data 429 harus diteruskan");
        assert_eq!(data_429["error"], "cooldown_active");
    }
}
