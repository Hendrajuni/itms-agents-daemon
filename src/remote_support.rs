use crate::config::ServerConfig;
use crate::hardening;
use crate::updater::{
    compute_file_sha256, current_agent_arch, resolve_download_url, verify_response_sha256_header,
};
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const RUSTDESK_EXE_PATH: &str = r"C:\Program Files\RustDesk\rustdesk.exe";
const RUSTDESK_SERVICE_NAME: &str = "RustDesk";
const RUSTDESK_CONFIG_DIR: &str =
    r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config";
const RUSTDESK_PWD_HASH_PATH: &str = r"C:\ProgramData\ITMS\rustdesk_pwd.hash";
const RUSTDESK_RECOVERY_ACTIONS: &str = "restart/5000/restart/5000/restart/5000";

/// Penanda in-memory agar hardening service RustDesk bersifat idempoten per sesi startup / pasca instalasi baru.
static RUSTDESK_HARDENED_APPLIED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDeskStatusInfo {
    pub rustdesk_id: Option<String>,
    /// Salah satu dari: `"running"`, `"stopped"`, `"not_installed"`
    pub rustdesk_status: String,
}

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RustDeskServerConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub id_server: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub relay_server: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub public_key: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub default_policy: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub remote_policy: String,
    #[serde(default, alias = "permanent_password", deserialize_with = "deserialize_null_default")]
    pub unattended_password: String,
    #[serde(default)]
    pub harden_rustdesk_service: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub installer_download_url: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub installer_sha256: String,
}

/// Menentukan apakah host sudah memiliki suffix `:port` (termasuk IPv6 `[::1]:21116`).
fn has_explicit_port(host: &str) -> bool {
    if let Some(rest) = host.strip_prefix('[') {
        rest.contains("]:")
    } else {
        host.matches(':').count() == 1
    }
}

/// Memformat `rendezvous_server` menjadi `<id_server>:21116` jika port belum dispesifikasikan.
fn format_rendezvous_server(id_server: &str) -> String {
    let trimmed = id_server.trim();
    if has_explicit_port(trimmed) {
        trimmed.to_string()
    } else {
        format!("{}:21116", trimmed)
    }
}

/// Mengecek status Windows Service `RustDesk` via `sc.exe query RustDesk`.
/// Mengembalikan `None` jika service tidak terdaftar (Error 1060).
fn query_rustdesk_service_state() -> Option<String> {
    let output = Command::new("sc.exe")
        .args(["query", RUSTDESK_SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    if !output.status.success() || stdout.contains("1060") {
        return None;
    }

    if stdout.contains("RUNNING") {
        Some("running".to_string())
    } else {
        Some("stopped".to_string())
    }
}

/// Parsing `id = '...'` dari konten file `RustDesk.toml`.
pub fn parse_rustdesk_id_from_toml(content: &str) -> Option<String> {
    let table: toml::Table = content.parse().ok()?;
    let id = table.get("id")?.as_str()?.trim();
    if id.is_empty() {
        None
    } else {
        Some(id.to_string())
    }
}

/// Memeriksa apakah konten `RustDesk.toml` masih memiliki `password = ''` atau key `password` belum ada.
/// Mengembalikan `true` jika password kosong / tidak ditemukan / gagal parse.
pub fn is_rustdesk_toml_password_empty(content: &str) -> bool {
    let Ok(table) = content.parse::<toml::Table>() else {
        return true;
    };
    match table.get("password").and_then(|v| v.as_str()) {
        Some(pwd) => pwd.trim().is_empty(),
        None => true,
    }
}

/// Memeriksa kondisi riil file `RustDesk.toml` di disk apakah `password` masih kosong atau file belum ada.
pub fn is_rustdesk_password_missing_on_disk(toml_path: &Path) -> bool {
    match fs::read_to_string(toml_path) {
        Ok(content) => is_rustdesk_toml_password_empty(&content),
        Err(_) => true,
    }
}

/// Fallback: mengeksekusi `rustdesk.exe --get-id` dengan timeout singkat (3 detik).
fn fetch_rustdesk_id_via_cli(exe_path: &Path) -> Option<String> {
    let mut child = Command::new(exe_path)
        .arg("--get-id")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let output = child.wait_with_output().ok()?;
                let stdout = String::from_utf8_lossy(&output.stdout);
                for line in stdout.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_alphanumeric()) {
                        return Some(trimmed.to_string());
                    }
                }
                return None;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    debug!("Timeout saat menjalankan rustdesk.exe --get-id");
                    return None;
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return None,
        }
    }
}

/// Discovery status instalasi, status Windows Service, dan RustDesk ID di endpoint.
pub fn collect_rustdesk_status() -> RustDeskStatusInfo {
    let exe_path = Path::new(RUSTDESK_EXE_PATH);
    let exe_exists = exe_path.exists();
    let service_state = query_rustdesk_service_state();

    if !exe_exists && service_state.is_none() {
        return RustDeskStatusInfo {
            rustdesk_id: None,
            rustdesk_status: "not_installed".to_string(),
        };
    }

    let rustdesk_status = service_state.unwrap_or_else(|| "stopped".to_string());

    // Prioritas 1: baca dari RustDesk.toml milik LocalService (cepat & aman di Session 0)
    let toml_path = PathBuf::from(RUSTDESK_CONFIG_DIR).join("RustDesk.toml");
    let mut rustdesk_id = fs::read_to_string(&toml_path)
        .ok()
        .and_then(|content| parse_rustdesk_id_from_toml(&content));

    // Fallback: jalankan rustdesk.exe --get-id jika ID belum ditemukan di TOML
    if rustdesk_id.is_none() && exe_exists {
        rustdesk_id = fetch_rustdesk_id_via_cli(exe_path);
    }

    RustDeskStatusInfo {
        rustdesk_id,
        rustdesk_status,
    }
}

/// Helper untuk mengupdate satu key string di `toml::Table`, mengembalikan `true` jika berubah.
fn set_string_if_changed(table: &mut toml::Table, key: &str, desired: &str) -> bool {
    match table.get(key).and_then(|v| v.as_str()) {
        Some(current) if current == desired => false,
        _ => {
            table.insert(key.to_string(), toml::Value::String(desired.to_string()));
            true
        }
    }
}

/// Menentukan policy efektif (`remote_policy` prioritas, fallback `default_policy`, default `"attended"`).
fn effective_policy(cfg: &RustDeskServerConfig) -> String {
    let rp = cfg.remote_policy.trim();
    if !rp.is_empty() {
        return rp.to_lowercase();
    }
    let dp = cfg.default_policy.trim();
    if !dp.is_empty() {
        return dp.to_lowercase();
    }
    "attended".to_string()
}

/// Membandingkan dan menyelaraskan konten `RustDesk2.toml` secara idempotent.
/// - Mempertahankan field existing (`nat_type`, `serial`, `local-ip-addr`, dll.).
/// - Mengembalikan `Ok(None)` jika seluruh nilai target sudah sama (anti-restart-loop).
/// - Mengembalikan `Ok(Some(new_toml_string))` jika ada perubahan nilai.
pub fn reconcile_rustdesk2_toml(
    existing_content: &str,
    cfg: &RustDeskServerConfig,
) -> Result<Option<String>, String> {
    let mut root: toml::Table = if existing_content.trim().is_empty() {
        toml::Table::new()
    } else {
        existing_content
            .parse::<toml::Table>()
            .map_err(|e| format!("Gagal memparsing RustDesk2.toml existing: {}", e))?
    };

    let id_server = cfg.id_server.trim();
    let relay_server = if cfg.relay_server.trim().is_empty() {
        id_server
    } else {
        cfg.relay_server.trim()
    };
    let public_key = cfg.public_key.trim();
    let rendezvous_server = format_rendezvous_server(id_server);
    let policy = effective_policy(cfg);

    let mut changed = false;

    if set_string_if_changed(&mut root, "rendezvous_server", &rendezvous_server) {
        changed = true;
    }

    // Pastikan tabel [options] ada tanpa menimpa key existing lainnya
    if !matches!(root.get("options"), Some(toml::Value::Table(_))) {
        root.insert("options".to_string(), toml::Value::Table(toml::Table::new()));
        changed = true;
    }

    if let Some(toml::Value::Table(options)) = root.get_mut("options") {
        if set_string_if_changed(options, "custom-rendezvous-server", id_server) {
            changed = true;
        }
        if set_string_if_changed(options, "relay-server", relay_server) {
            changed = true;
        }
        if set_string_if_changed(options, "key", public_key) {
            changed = true;
        }

        match policy.as_str() {
            "attended" => {
                if set_string_if_changed(options, "approve-mode", "click") {
                    changed = true;
                }
                if set_string_if_changed(options, "verification-method", "use-temporary-password") {
                    changed = true;
                }
            }
            "unattended" => {
                if set_string_if_changed(options, "approve-mode", "password") {
                    changed = true;
                }
                if set_string_if_changed(options, "verification-method", "use-permanent-password") {
                    changed = true;
                }
            }
            _ => {}
        }
    }

    if !changed {
        return Ok(None);
    }

    let serialized = toml::to_string_pretty(&root)
        .map_err(|e| format!("Gagal serialisasi RustDesk2.toml: {}", e))?;
    Ok(Some(serialized))
}

fn stop_rustdesk_service() {
    let _ = Command::new("sc.exe")
        .args(["stop", RUSTDESK_SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    // Tunggu hingga service benar-benar berhenti (maksimal 5 detik)
    for _ in 0..10 {
        if query_rustdesk_service_state().as_deref() != Some("running") {
            break;
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn start_rustdesk_service() {
    let _ = Command::new("sc.exe")
        .args(["start", RUSTDESK_SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

/// Menunggu Windows Service `RustDesk` masuk state `running` (maksimal `max_wait_secs` detik).
fn wait_for_rustdesk_service_running(max_wait_secs: u64) -> bool {
    let deadline = Instant::now() + Duration::from_secs(max_wait_secs);
    while Instant::now() < deadline {
        if query_rustdesk_service_state().as_deref() == Some("running") {
            return true;
        }
        thread::sleep(Duration::from_millis(500));
    }
    query_rustdesk_service_state().as_deref() == Some("running")
}

/// Menghitung hash SHA-256 hex lowercase untuk teks password unattended.
pub fn compute_password_sha256(password: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        hex.push_str(&format!("{:02x}", b));
    }
    hex
}

/// Menjalankan `C:\Program Files\RustDesk\rustdesk.exe --password <password>` secara silent dengan timeout 15 detik.
fn set_rustdesk_permanent_password_cli(password: &str) -> Result<(), String> {
    let exe_path = Path::new(RUSTDESK_EXE_PATH);
    if !exe_path.exists() {
        return Err(format!("Executable RustDesk tidak ditemukan di {}", RUSTDESK_EXE_PATH));
    }

    let mut child = Command::new(exe_path)
        .args(["--password", password])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Gagal menjalankan rustdesk.exe --password: {}", e))?;

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!(
                    "rustdesk.exe --password selesai dengan exit code {:?}",
                    status.code()
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Timeout (15 detik) saat menerapkan permanent password RustDesk".to_string());
                }
                thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("Error menunggu rustdesk.exe --password: {}", e)),
        }
    }
}

/// Helper testable & idempoten untuk menyinkronkan permanent password RustDesk terhadap cache hash lokal
/// DAN kondisi riil `RustDesk.toml` (jika `rustdesk_toml_path` disediakan dan `password = ''` / belum ada,
/// maka `apply_fn` tetap dipaksa dijalankan meski hash cache lokal cocok).
/// Mengembalikan `Ok(true)` jika password diperbarui, atau `Ok(false)` jika sudah sinkron / kosong.
pub fn sync_unattended_password_checked<F>(
    password: &str,
    hash_cache_path: &Path,
    rustdesk_toml_path: Option<&Path>,
    apply_fn: F,
) -> Result<bool, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    let trimmed = password.trim();
    if trimmed.is_empty() {
        return Ok(false);
    }

    let toml_pwd_missing = rustdesk_toml_path
        .map(is_rustdesk_password_missing_on_disk)
        .unwrap_or(false);

    let desired_hash = compute_password_sha256(trimmed);
    let hash_matches = fs::read_to_string(hash_cache_path)
        .ok()
        .map(|h| h.trim().eq_ignore_ascii_case(&desired_hash))
        .unwrap_or(false);

    if hash_matches && !toml_pwd_missing {
        return Ok(false);
    }

    if hash_matches && toml_pwd_missing {
        warn!(
            "RustDesk.toml masih memiliki password kosong/tidak ada meskipun cache hash cocok; memaksa ulang penerapan permanent password RustDesk."
        );
    }

    apply_fn(trimmed)?;

    if let Some(parent) = hash_cache_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder cache hash password RustDesk: {}", e))?;
    }
    fs::write(hash_cache_path, &desired_hash)
        .map_err(|e| format!("Gagal menyimpan hash password RustDesk ke {:?}: {}", hash_cache_path, e))?;

    Ok(true)
}

/// Wrapper backward-compatible untuk menyinkronkan permanent password RustDesk terhadap cache hash lokal.
#[allow(dead_code)]
pub fn sync_unattended_password_with_runner<F>(
    password: &str,
    hash_cache_path: &Path,
    apply_fn: F,
) -> Result<bool, String>
where
    F: FnOnce(&str) -> Result<(), String>,
{
    sync_unattended_password_checked(password, hash_cache_path, None, apply_fn)
}

/// Menerapkan Anti-Stop Hardening pada Windows Service `RustDesk` secara idempoten:
/// 1. SDDL DACL Lock (`SY`=Full Control; `BA`/`IU`/`SU`=Read/Query Only).
/// 2. SCM Auto-Recovery (`sc.exe failure RustDesk reset= 86400 actions= restart/5000/restart/5000/restart/5000`).
pub fn ensure_rustdesk_service_hardening() {
    if RUSTDESK_HARDENED_APPLIED.load(Ordering::Relaxed) {
        return;
    }

    if query_rustdesk_service_state().is_none() {
        debug!("Service RustDesk belum terdaftar; menunda anti-stop hardening.");
        return;
    }

    let mut sddl_ok = true;
    if !hardening::is_sddl_locked_for_service(RUSTDESK_SERVICE_NAME) {
        match hardening::apply_sddl_lock_for_service(RUSTDESK_SERVICE_NAME) {
            Ok(()) => info!(
                "RustDesk Anti-Stop Hardening aktif: SDDL DACL Lock diterapkan pada service '{}'.",
                RUSTDESK_SERVICE_NAME
            ),
            Err(e) => {
                warn!("Gagal menerapkan SDDL Lock pada service RustDesk: {}", e);
                sddl_ok = false;
            }
        }
    } else {
        debug!("SDDL DACL Lock pada service RustDesk sudah aktif.");
    }

    let mut recovery_ok = true;
    match hardening::configure_service_recovery_for(
        RUSTDESK_SERVICE_NAME,
        RUSTDESK_RECOVERY_ACTIONS,
        false,
    ) {
        Ok(()) => info!(
            "RustDesk Anti-Stop Hardening aktif: SCM Auto-Recovery ({}) diterapkan.",
            RUSTDESK_RECOVERY_ACTIONS
        ),
        Err(e) => {
            warn!("Gagal menerapkan SCM Auto-Recovery pada service RustDesk: {}", e);
            recovery_ok = false;
        }
    }

    if sddl_ok && recovery_ok {
        RUSTDESK_HARDENED_APPLIED.store(true, Ordering::Relaxed);
    }
}

/// Menerapkan konfigurasi & policy RustDesk dari respons heartbeat ITMS Pro secara idempotent.
/// Mengembalikan `true` jika ada perubahan config atau state service yang dilakukan.
pub fn apply_rustdesk_config(cfg: &RustDeskServerConfig) -> bool {
    if !cfg.enabled || cfg.id_server.trim().is_empty() {
        return false;
    }

    let status = collect_rustdesk_status();
    if status.rustdesk_status == "not_installed" {
        RUSTDESK_HARDENED_APPLIED.store(false, Ordering::Relaxed);
        debug!("RustDesk belum terpasang di endpoint; melewati auto-inject config.");
        return false;
    }

    let policy = effective_policy(cfg);

    // Kebijakan disabled: hentikan service jika sedang berjalan (SY tetap punya Full Control untuk stop)
    if policy == "disabled" {
        if status.rustdesk_status == "running" {
            info!("Remote Support policy='disabled': menghentikan Windows Service RustDesk.");
            stop_rustdesk_service();
            return true;
        }
        return false;
    }

    if policy != "attended" && policy != "unattended" {
        warn!("Remote Support policy tidak dikenal '{}'; melewati konfigurasi.", policy);
        return false;
    }

    let config_dir = PathBuf::from(RUSTDESK_CONFIG_DIR);
    let config_path = config_dir.join("RustDesk2.toml");

    let existing_content = fs::read_to_string(&config_path).unwrap_or_default();
    let mut needs_restart = false;

    match reconcile_rustdesk2_toml(&existing_content, cfg) {
        Ok(Some(new_content)) => {
            if let Err(e) = fs::create_dir_all(&config_dir) {
                warn!("Gagal membuat direktori config RustDesk: {}", e);
                return false;
            }
            if let Err(e) = fs::write(&config_path, new_content) {
                warn!("Gagal menulis RustDesk2.toml: {}", e);
                return false;
            }
            info!(
                "Konfigurasi RustDesk2.toml diperbarui (server={}, policy={}).",
                cfg.id_server.trim(),
                policy
            );
            needs_restart = true;
        }
        Ok(None) => {}
        Err(e) => {
            warn!("Melewati pembaruan RustDesk2.toml karena error parsing: {}", e);
            return false;
        }
    }

    let mut changed = false;
    if needs_restart {
        info!("Merestart Windows Service RustDesk agar konfigurasi RustDesk2.toml baru aktif...");
        stop_rustdesk_service();
        start_rustdesk_service();
        let _ = wait_for_rustdesk_service_running(8);
        changed = true;
    } else if status.rustdesk_status == "stopped" {
        info!(
            "Konfigurasi RustDesk sudah sinkron (policy={}), menyalakan service RustDesk yang sedang berhenti.",
            policy
        );
        start_rustdesk_service();
        let _ = wait_for_rustdesk_service_running(8);
        changed = true;
    }

    // Central Unattended Permanent Password:
    // Cek kondisi riil RustDesk.toml (`password = ''` / belum ada) SEBELUM skip meskipun hash cache cocok.
    if policy == "unattended" {
        if cfg.unattended_password.trim().is_empty() {
            warn!("Remote Support policy='unattended', tetapi unattended_password dari server ITMS kosong.");
        } else {
            let hash_path = Path::new(RUSTDESK_PWD_HASH_PATH);
            let rustdesk_toml_path = config_dir.join("RustDesk.toml");
            match sync_unattended_password_checked(
                &cfg.unattended_password,
                hash_path,
                Some(&rustdesk_toml_path),
                set_rustdesk_permanent_password_cli,
            ) {
                Ok(true) => {
                    info!(
                        "Central Unattended Permanent Password RustDesk berhasil diterapkan via LocalSystem (len={}).",
                        cfg.unattended_password.trim().len()
                    );
                    // Verifikasi cepat apakah RustDesk.toml sudah terisi; jika masih kosong hapus hash cache agar dicoba ulang
                    thread::sleep(Duration::from_millis(500));
                    if is_rustdesk_password_missing_on_disk(&rustdesk_toml_path) {
                        warn!(
                            "Verifikasi pasca rustdesk.exe --password: password di RustDesk.toml masih kosong; cache hash dibersihkan agar dicoba ulang pada siklus berikutnya."
                        );
                        let _ = fs::remove_file(hash_path);
                    }
                    changed = true;
                }
                Ok(false) => {
                    debug!("Central Unattended Permanent Password RustDesk sudah sinkron (hash & RustDesk.toml terverifikasi).");
                }
                Err(e) => {
                    warn!("Gagal menerapkan permanent password RustDesk: {}", e);
                }
            }
        }
    }

    // Anti-Stop Hardening pada Windows Service RustDesk (idempoten)
    if cfg.harden_rustdesk_service {
        ensure_rustdesk_service_hardening();
    }

    changed
}

/// Memvalidasi string SHA-256 (harus tepat 64 karakter hex) dan menormalisasi ke lowercase.
pub fn validate_sha256_hex(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_lowercase();
    if normalized.len() == 64 && normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(normalized)
    } else {
        None
    }
}

/// Menentukan path temporary installer RustDesk di `%PROGRAMDATA%\ITMS\tmp\rustdesk-installer.exe`.
fn rustdesk_installer_temp_path() -> PathBuf {
    let program_data =
        std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    PathBuf::from(program_data)
        .join("ITMS")
        .join("tmp")
        .join("rustdesk-installer.exe")
}

/// Menjalankan `rustdesk-installer.exe --silent-install` dengan timeout ~120 detik.
fn run_silent_installer_blocking(installer_path: &Path) -> Result<(), String> {
    let mut child = Command::new(installer_path)
        .arg("--silent-install")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("Gagal mengeksekusi rustdesk-installer.exe: {}", e))?;

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    return Ok(());
                }
                return Err(format!(
                    "Silent install RustDesk selesai dengan exit code {:?}",
                    status.code()
                ));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Timeout (120 detik) saat menjalankan silent install RustDesk".to_string());
                }
                thread::sleep(Duration::from_millis(500));
            }
            Err(e) => return Err(format!("Error menunggu proses installer RustDesk: {}", e)),
        }
    }
}

/// Memastikan URL download installer RustDesk menyertakan query parameter `arch=<agent_arch>`
/// apabila belum ada di query string (idempoten).
pub fn append_arch_query_param(url: &str, arch: &str) -> String {
    let trimmed = url.trim();
    if let Some((_, query)) = trimmed.split_once('?') {
        let has_arch = query.split('&').any(|pair| {
            pair.split_once('=')
                .map(|(k, _)| k.eq_ignore_ascii_case("arch"))
                .unwrap_or(false)
        });
        if has_arch {
            return trimmed.to_string();
        }
        format!("{}&arch={}", trimmed, arch)
    } else {
        format!("{}?arch={}", trimmed, arch)
    }
}

/// Memvalidasi header `Content-Type` agar respons HTML (misal halaman login/error/proxy) ditolak sebelum dieksekusi.
pub fn validate_installer_content_type(headers: &HeaderMap) -> Result<(), String> {
    if let Some(ct_val) = headers.get(reqwest::header::CONTENT_TYPE) {
        let ct = ct_val
            .to_str()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if ct.contains("text/html") || ct.contains("application/xhtml") {
            return Err(format!(
                "Content-Type tidak valid untuk installer executable: '{}' (kemungkinan halaman error/redirect HTML)",
                ct
            ));
        }
    }
    Ok(())
}

/// Memvalidasi 2 byte pertama file installer adalah magic bytes Windows PE `MZ` (`0x4D 0x5A`).
pub fn validate_pe_magic_bytes(bytes: &[u8]) -> Result<(), String> {
    if bytes.len() < 2 {
        return Err(format!(
            "Ukuran file installer terlalu kecil ({} bytes), bukan binary PE valid",
            bytes.len()
        ));
    }
    if bytes[0] != 0x4D || bytes[1] != 0x5A {
        return Err(format!(
            "Magic bytes file installer bukan Windows PE 'MZ' (ditemukan: 0x{:02X} 0x{:02X}, ukuran={} bytes)",
            bytes[0],
            bytes[1],
            bytes.len()
        ));
    }
    Ok(())
}

/// Membangun HTTP headers untuk request download installer RustDesk (termasuk `X-Agent-Arch`).
pub fn build_installer_headers(server_cfg: &ServerConfig, machine_uuid: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    if let Ok(key_val) = HeaderValue::from_str(&server_cfg.agent_key) {
        headers.insert("X-ITMS-Agent-Key", key_val.clone());
        headers.insert("X-ITMS-Agent-Token", key_val);
    }
    if let Ok(uuid_val) = HeaderValue::from_str(machine_uuid) {
        headers.insert("X-Machine-UUID", uuid_val);
    }
    headers.insert("X-Agent-Arch", HeaderValue::from_static(current_agent_arch()));
    headers
}

/// Fase 2A: Controlled Silent Install RustDesk (`INSTALL_RUSTDESK`).
/// - Jika sudah terpasang, langsung menerapkan `apply_rustdesk_config`.
/// - Mengunduh installer via HTTPS (support path relatif + auth headers), verifikasi SHA-256 100%,
///   menjalankan `--silent-install`, membersihkan file temp, lalu menerapkan config & policy.
pub async fn install_rustdesk_silent(
    server_cfg: ServerConfig,
    machine_uuid: String,
    cfg: RustDeskServerConfig,
) -> Result<(), String> {
    // 1. Cek ulang apakah RustDesk sudah terpasang
    if Path::new(RUSTDESK_EXE_PATH).exists() {
        info!("RustDesk sudah terpasang di endpoint; langsung menerapkan konfigurasi & policy...");
        let cfg_clone = cfg.clone();
        let _ = tokio::task::spawn_blocking(move || apply_rustdesk_config(&cfg_clone)).await;
        return Ok(());
    }

    // 2. Validasi URL download & SHA-256
    let raw_url = cfg.installer_download_url.trim();
    if raw_url.is_empty() {
        return Err("installer_download_url kosong pada rustdesk_config".to_string());
    }
    let expected_sha = validate_sha256_hex(&cfg.installer_sha256)
        .ok_or_else(|| "installer_sha256 tidak valid (harus 64 karakter hex)".to_string())?;

    let arch = current_agent_arch();
    let resolved_url = resolve_download_url(&server_cfg.url, raw_url);
    let full_dl_url = append_arch_query_param(&resolved_url, arch);
    info!(
        "INSTALL_RUSTDESK: Memulai Controlled Silent Install (arch={}). Mengunduh installer dari {}...",
        arch, full_dl_url
    );

    // 3. Unduh installer ke %PROGRAMDATA%\ITMS\tmp\rustdesk-installer.exe (timeout 180s)
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .build()
        .map_err(|e| format!("Gagal membangun HTTP client: {}", e))?;

    let headers = build_installer_headers(&server_cfg, &machine_uuid);

    let res = client
        .get(&full_dl_url)
        .headers(headers)
        .send()
        .await
        .map_err(|e| {
            error!("INSTALL_RUSTDESK GAGAL [network]: {} (url={})", e, full_dl_url);
            format!("Gagal mengunduh installer RustDesk: {}", e)
        })?;

    let http_status = res.status();
    let content_type = res
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("<none>")
        .to_string();

    if !http_status.is_success() {
        let reason = format!(
            "Download installer RustDesk gagal: HTTP {} (Content-Type={}, url={})",
            http_status, content_type, full_dl_url
        );
        error!("INSTALL_RUSTDESK ABORT: {}", reason);
        return Err(reason);
    }

    if let Err(e) = validate_installer_content_type(res.headers()) {
        error!(
            "INSTALL_RUSTDESK ABORT [invalid_content_type]: {} (HTTP {}, url={})",
            e, http_status, full_dl_url
        );
        return Err(e);
    }

    if let Err(e) = verify_response_sha256_header(res.headers(), &expected_sha) {
        error!("INSTALL_RUSTDESK ABORT [sha256_header]: {} (HTTP {})", e, http_status);
        return Err(e);
    }

    let bytes = res
        .bytes()
        .await
        .map_err(|e| {
            error!("INSTALL_RUSTDESK GAGAL [read_body]: {}", e);
            format!("Gagal membaca body installer RustDesk: {}", e)
        })?;

    if let Err(e) = validate_pe_magic_bytes(&bytes) {
        error!(
            "INSTALL_RUSTDESK ABORT [invalid_pe_magic]: {} (HTTP {}, Content-Type={})",
            e, http_status, content_type
        );
        return Err(e);
    }
    info!(
        "INSTALL_RUSTDESK: Unduhan selesai (HTTP {}, Content-Type={}, ukuran={} bytes, PE magic 'MZ' valid).",
        http_status,
        content_type,
        bytes.len()
    );

    let installer_path = rustdesk_installer_temp_path();
    if let Some(parent) = installer_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder tmp installer: {}", e))?;
    }

    {
        let mut out = File::create(&installer_path)
            .map_err(|e| format!("Gagal membuat file temp installer: {}", e))?;
        out.write_all(&bytes)
            .map_err(|e| format!("Gagal menulis file temp installer: {}", e))?;
        out.sync_all()
            .map_err(|e| format!("Gagal sync file temp installer: {}", e))?;
    }

    // 4. Verifikasi SHA-256 100%
    let actual_sha = compute_file_sha256(&installer_path).map_err(|e| {
        let _ = fs::remove_file(&installer_path);
        format!("Gagal menghitung SHA-256 installer RustDesk: {}", e)
    })?;

    if actual_sha != expected_sha {
        let _ = fs::remove_file(&installer_path);
        error!(
            "INSTALL_RUSTDESK ABORT: SHA-256 tidak cocok! Expected={}, Actual={}",
            expected_sha, actual_sha
        );
        return Err("SHA-256 installer RustDesk mismatch".to_string());
    }
    info!(
        "SHA-256 installer RustDesk terverifikasi cocok ({}). Menjalankan --silent-install...",
        &actual_sha[..12]
    );

    // 5. Eksekusi silent install (timeout 120s) dan selalu bersihkan file temp
    let path_for_exec = installer_path.clone();
    let install_result =
        tokio::task::spawn_blocking(move || run_silent_installer_blocking(&path_for_exec))
            .await
            .map_err(|e| format!("Task silent install panic/join error: {}", e))?;

    let _ = fs::remove_file(&installer_path);
    install_result?;

    info!("Silent install RustDesk selesai. Menunggu Windows Service RustDesk aktif & RustDesk.toml siap (maks 20 detik)...");
    let rustdesk_toml_path = PathBuf::from(RUSTDESK_CONFIG_DIR).join("RustDesk.toml");
    for _ in 0..20 {
        let svc_running = query_rustdesk_service_state().as_deref() == Some("running");
        if svc_running && rustdesk_toml_path.exists() {
            info!("Windows Service RustDesk aktif (Running) dan RustDesk.toml siap.");
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // Reset flag hardening & bersihkan cache hash password lama agar fresh install pasti menerapkan password unattended
    RUSTDESK_HARDENED_APPLIED.store(false, Ordering::Relaxed);
    let _ = fs::remove_file(RUSTDESK_PWD_HASH_PATH);

    // 6. Auto-inject RustDesk2.toml, terapkan policy, unattended password, & anti-stop hardening
    let cfg_apply = cfg.clone();
    let _ = tokio::task::spawn_blocking(move || apply_rustdesk_config(&cfg_apply)).await;
    info!("Instalasi & auto-konfigurasi RustDesk selesai. ID akan dilaporkan pada heartbeat berikutnya.");

    Ok(())
}

/// Memicu handler `INSTALL_RUSTDESK` (`install_rustdesk_silent`) secara asynchronous di background
/// dengan proteksi anti-double-install (`AtomicBool`).
/// Mengembalikan `true` jika task instalasi baru berhasil dijadwalkan, atau `false` jika instalasi
/// sebelumnya masih berjalan.
pub fn spawn_install_rustdesk_async(
    runtime_handle: &tokio::runtime::Handle,
    installing_flag: Arc<AtomicBool>,
    server_cfg: ServerConfig,
    machine_uuid: String,
    cfg: RustDeskServerConfig,
) -> bool {
    if installing_flag
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return false;
    }

    runtime_handle.spawn(async move {
        match install_rustdesk_silent(server_cfg, machine_uuid, cfg).await {
            Ok(()) => info!("INSTALL_RUSTDESK SUKSES: RustDesk terpasang dan terkonfigurasi."),
            Err(e) => error!("INSTALL_RUSTDESK GAGAL: {}", e),
        }
        installing_flag.store(false, Ordering::SeqCst);
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg(policy: &str) -> RustDeskServerConfig {
        RustDeskServerConfig {
            enabled: true,
            id_server: "remote.example.test".to_string(),
            relay_server: "relay.example.test".to_string(),
            public_key: "TEST_PUBLIC_KEY_BASE64==".to_string(),
            default_policy: "attended".to_string(),
            remote_policy: policy.to_string(),
            unattended_password: String::new(),
            harden_rustdesk_service: false,
            installer_download_url: String::new(),
            installer_sha256: String::new(),
        }
    }

    #[test]
    fn test_parse_rustdesk_id_from_toml() {
        let toml_content = r#"
id = '123456789'
enc_id = 'abcdef'
"#;
        assert_eq!(
            parse_rustdesk_id_from_toml(toml_content),
            Some("123456789".to_string())
        );

        let empty_id = "id = ''\n";
        assert_eq!(parse_rustdesk_id_from_toml(empty_id), None);
    }

    #[test]
    fn test_reconcile_preserves_existing_fields_and_is_idempotent_attended() {
        let existing = r#"
nat_type = 1
serial = 42
local-ip-addr = '192.168.1.50'

[options]
custom-existing-opt = 'keep-me'
"#;
        let cfg = sample_cfg("attended");

        // Pass 1: harus menghasilkan konten baru
        let updated = reconcile_rustdesk2_toml(existing, &cfg)
            .expect("reconcile harus sukses")
            .expect("pass pertama harus mendeteksi perubahan");

        let parsed: toml::Table = updated.parse().expect("output harus valid TOML");
        assert_eq!(
            parsed.get("rendezvous_server").and_then(|v| v.as_str()),
            Some("remote.example.test:21116")
        );
        assert_eq!(parsed.get("nat_type").and_then(|v| v.as_integer()), Some(1));
        assert_eq!(parsed.get("serial").and_then(|v| v.as_integer()), Some(42));
        assert_eq!(
            parsed.get("local-ip-addr").and_then(|v| v.as_str()),
            Some("192.168.1.50")
        );

        let opts = parsed
            .get("options")
            .and_then(|v| v.as_table())
            .expect("[options] harus ada");
        assert_eq!(
            opts.get("custom-existing-opt").and_then(|v| v.as_str()),
            Some("keep-me")
        );
        assert_eq!(
            opts.get("custom-rendezvous-server").and_then(|v| v.as_str()),
            Some("remote.example.test")
        );
        assert_eq!(
            opts.get("relay-server").and_then(|v| v.as_str()),
            Some("relay.example.test")
        );
        assert_eq!(
            opts.get("key").and_then(|v| v.as_str()),
            Some("TEST_PUBLIC_KEY_BASE64==")
        );
        assert_eq!(
            opts.get("approve-mode").and_then(|v| v.as_str()),
            Some("click")
        );
        assert_eq!(
            opts.get("verification-method").and_then(|v| v.as_str()),
            Some("use-temporary-password")
        );

        // Pass 2 (Idempotency): tidak boleh ada perubahan lagi
        let second_pass = reconcile_rustdesk2_toml(&updated, &cfg)
            .expect("reconcile pass kedua harus sukses");
        assert!(
            second_pass.is_none(),
            "Config identik tidak boleh memicu penulisan ulang / restart service!"
        );
    }

    #[test]
    fn test_reconcile_unattended_sets_password_mode_and_fallback_relay() {
        let existing = r#"
rendezvous_server = 'remote.example.test:21116'

[options]
custom-rendezvous-server = 'remote.example.test'
relay-server = 'remote.example.test'
key = 'TEST_PUBLIC_KEY_BASE64=='
approve-mode = 'click'
verification-method = 'use-temporary-password'
"#;
        let mut cfg = sample_cfg("unattended");
        cfg.relay_server = String::new(); // uji fallback relay_server -> id_server

        let updated = reconcile_rustdesk2_toml(existing, &cfg)
            .expect("reconcile harus sukses")
            .expect("perubahan approve-mode & verification-method harus terdeteksi");

        let parsed: toml::Table = updated.parse().unwrap();
        let opts = parsed.get("options").unwrap().as_table().unwrap();
        assert_eq!(
            opts.get("approve-mode").and_then(|v| v.as_str()),
            Some("password")
        );
        assert_eq!(
            opts.get("verification-method").and_then(|v| v.as_str()),
            Some("use-permanent-password")
        );
        assert_eq!(
            opts.get("relay-server").and_then(|v| v.as_str()),
            Some("remote.example.test")
        );

        // Idempotent pada pass kedua
        let second_pass = reconcile_rustdesk2_toml(&updated, &cfg).unwrap();
        assert!(second_pass.is_none());
    }

    #[test]
    fn test_sync_unattended_password_idempotent() {
        let tmp_hash = std::env::temp_dir().join(format!(
            "itms_rustdesk_pwd_hash_test_{}.hash",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_hash);

        let mut invoke_count = 0usize;

        // Password kosong -> tidak melakukan apa-apa
        let res_empty = sync_unattended_password_with_runner("   ", &tmp_hash, |_| {
            invoke_count += 1;
            Ok(())
        })
        .unwrap();
        assert!(!res_empty);
        assert_eq!(invoke_count, 0);

        // Pass 1: password baru -> runner dipanggil 1x dan hash tersimpan
        let res1 = sync_unattended_password_with_runner("CentralITMS#Unattended1", &tmp_hash, |pwd| {
            assert_eq!(pwd, "CentralITMS#Unattended1");
            invoke_count += 1;
            Ok(())
        })
        .unwrap();
        assert!(res1);
        assert_eq!(invoke_count, 1);
        assert_eq!(
            fs::read_to_string(&tmp_hash).unwrap().trim(),
            compute_password_sha256("CentralITMS#Unattended1")
        );

        // Pass 2: password identik -> idempoten, runner TIDAK dipanggil lagi
        let res2 = sync_unattended_password_with_runner("CentralITMS#Unattended1", &tmp_hash, |_| {
            invoke_count += 1;
            Ok(())
        })
        .unwrap();
        assert!(!res2);
        assert_eq!(invoke_count, 1);

        // Pass 3: rotasi password baru -> runner dipanggil lagi dan hash diperbarui
        let res3 = sync_unattended_password_with_runner("RotatedPass#2026", &tmp_hash, |pwd| {
            assert_eq!(pwd, "RotatedPass#2026");
            invoke_count += 1;
            Ok(())
        })
        .unwrap();
        assert!(res3);
        assert_eq!(invoke_count, 2);
        assert_eq!(
            fs::read_to_string(&tmp_hash).unwrap().trim(),
            compute_password_sha256("RotatedPass#2026")
        );

        let _ = fs::remove_file(&tmp_hash);
    }

    #[test]
    fn test_custom_port_in_id_server_is_preserved() {
        let mut cfg = sample_cfg("attended");
        cfg.id_server = "remote.example.test:21200".to_string();

        let updated = reconcile_rustdesk2_toml("", &cfg)
            .unwrap()
            .expect("harus menghasilkan config baru");
        let parsed: toml::Table = updated.parse().unwrap();
        assert_eq!(
            parsed.get("rendezvous_server").and_then(|v| v.as_str()),
            Some("remote.example.test:21200")
        );
    }

    #[test]
    fn test_installer_url_resolution_relative_and_absolute() {
        let server_url = "https://itms.example.test/network/api/telemetry/push/";
        assert_eq!(
            resolve_download_url(server_url, "/network/api/remote-support/rustdesk-installer/"),
            "https://itms.example.test/network/api/remote-support/rustdesk-installer/"
        );
        assert_eq!(
            resolve_download_url(server_url, "https://cdn.example.test/rustdesk-setup.exe"),
            "https://cdn.example.test/rustdesk-setup.exe"
        );
    }

    #[test]
    fn test_validate_sha256_hex_and_file_verification() {
        let valid_upper = "327F60F9985699343BC311AECA4A9F09BC74E20480B6F2A1C83AD7CF741A746A";
        assert_eq!(
            validate_sha256_hex(valid_upper),
            Some(valid_upper.to_lowercase())
        );
        assert_eq!(validate_sha256_hex("too-short"), None);
        assert_eq!(
            validate_sha256_hex(
                "ZZZZ60F9985699343BC311AECA4A9F09BC74E20480B6F2A1C83AD7CF741A746A"
            ),
            None
        );

        let tmp = std::env::temp_dir().join("itms_rustdesk_sha_test.bin");
        fs::write(&tmp, b"rustdesk-installer-test-payload").unwrap();
        let computed = compute_file_sha256(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        assert_eq!(validate_sha256_hex(&computed), Some(computed));
    }

    #[test]
    fn test_rustdesk_installer_headers_include_x_agent_arch() {
        let server_cfg = ServerConfig {
            url: "https://itms.example.test/network/api/telemetry/push/".to_string(),
            agent_key: "rd-agent-key".to_string(),
            logs_url: None,
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 15,
        };
        let headers = build_installer_headers(&server_cfg, "UUID-RD-TEST");
        assert_eq!(
            headers.get("X-Agent-Arch").and_then(|v| v.to_str().ok()),
            Some(std::env::consts::ARCH)
        );
        assert_eq!(
            headers.get("X-ITMS-Agent-Key").and_then(|v| v.to_str().ok()),
            Some("rd-agent-key")
        );
        assert_eq!(
            headers.get("X-Machine-UUID").and_then(|v| v.to_str().ok()),
            Some("UUID-RD-TEST")
        );
    }

    #[test]
    fn test_append_arch_query_param_and_installer_validations() {
        assert_eq!(
            append_arch_query_param(
                "https://itms.example.test/network/api/remote-support/rustdesk-installer/",
                "x86"
            ),
            "https://itms.example.test/network/api/remote-support/rustdesk-installer/?arch=x86"
        );
        assert_eq!(
            append_arch_query_param(
                "https://itms.example.test/network/api/remote-support/rustdesk-installer/?foo=1",
                "x86_64"
            ),
            "https://itms.example.test/network/api/remote-support/rustdesk-installer/?foo=1&arch=x86_64"
        );
        assert_eq!(
            append_arch_query_param(
                "https://itms.example.test/network/api/remote-support/rustdesk-installer/?arch=x86",
                "x86_64"
            ),
            "https://itms.example.test/network/api/remote-support/rustdesk-installer/?arch=x86"
        );

        // Content-Type validation
        let mut html_headers = HeaderMap::new();
        html_headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        assert!(validate_installer_content_type(&html_headers).is_err());

        let mut xhtml_headers = HeaderMap::new();
        xhtml_headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/xhtml+xml"),
        );
        assert!(validate_installer_content_type(&xhtml_headers).is_err());

        let mut bin_headers = HeaderMap::new();
        bin_headers.insert(
            reqwest::header::CONTENT_TYPE,
            HeaderValue::from_static("application/octet-stream"),
        );
        assert!(validate_installer_content_type(&bin_headers).is_ok());

        // PE MZ magic bytes validation
        assert!(validate_pe_magic_bytes(b"MZ\x90\x00\x03\x00").is_ok());
        assert!(validate_pe_magic_bytes(b"<!DOCTYPE html>").is_err());
        assert!(validate_pe_magic_bytes(b"M").is_err());
        assert!(validate_pe_magic_bytes(b"").is_err());
    }

    #[test]
    fn test_is_rustdesk_toml_password_empty() {
        assert!(is_rustdesk_toml_password_empty("id = '1238312'\npassword = ''\n"));
        assert!(is_rustdesk_toml_password_empty("id = '1238312'\npassword = '   '\n"));
        assert!(is_rustdesk_toml_password_empty("id = '1238312'\nenc_id = 'abc'\n"));
        assert!(is_rustdesk_toml_password_empty(""));
        assert!(is_rustdesk_toml_password_empty("invalid = [toml"));
        assert!(!is_rustdesk_toml_password_empty(
            "id = '1238312'\npassword = '00EncryptedPasswordHash=='\n"
        ));
    }

    #[test]
    fn test_sync_unattended_password_forces_reapply_when_toml_password_empty() {
        let tmp_dir = std::env::temp_dir().join("itms_rd_pwd_toml_test");
        let _ = fs::create_dir_all(&tmp_dir);
        let hash_path = tmp_dir.join("rustdesk_pwd.hash");
        let toml_path = tmp_dir.join("RustDesk.toml");

        let pw = "UnattendedSecret#2026";
        let pw_hash = compute_password_sha256(pw);

        // Skenario 1: Cache hash sudah cocok, TAPI RustDesk.toml berisi password = '' -> WAJIB paksa apply!
        fs::write(&hash_path, &pw_hash).unwrap();
        fs::write(&toml_path, "id = '1238312'\npassword = ''\n").unwrap();

        let mut called = 0usize;
        let res = sync_unattended_password_checked(pw, &hash_path, Some(&toml_path), |applied_pw| {
            called += 1;
            assert_eq!(applied_pw, pw);
            // Simulasikan rustdesk.exe --password mengisi password di RustDesk.toml
            fs::write(&toml_path, "id = '1238312'\npassword = '00EncryptedValue'\n").unwrap();
            Ok(())
        });
        assert_eq!(res, Ok(true));
        assert_eq!(called, 1);

        // Skenario 2: Cache hash cocok DAN RustDesk.toml sudah terisi -> idempoten (skip)
        let res2 = sync_unattended_password_checked(pw, &hash_path, Some(&toml_path), |_| {
            panic!("Tidak boleh dipanggil ulang jika hash cocok dan RustDesk.toml sudah terisi")
        });
        assert_eq!(res2, Ok(false));

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_rustdesk_server_config_handles_null_fields() {
        let json_with_null = r#"{
            "enabled": true,
            "id_server": "remote.example.test",
            "relay_server": null,
            "public_key": "PUBKEY==",
            "default_policy": "unattended",
            "remote_policy": null,
            "unattended_password": null
        }"#;
        let parsed: RustDeskServerConfig = serde_json::from_str(json_with_null)
            .expect("JSON dengan field null pada rustdesk_config wajib ter-parse aman");
        assert!(parsed.enabled);
        assert_eq!(parsed.relay_server, "");
        assert_eq!(parsed.remote_policy, "");
        assert_eq!(parsed.unattended_password, "");
    }
}
