use crate::config::ServerConfig;
use crate::hardening;
use crate::service::SERVICE_NAME;
use reqwest::header::{HeaderMap, HeaderValue};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{debug, error, info, warn};

#[derive(Debug, Deserialize)]
pub struct LatestReleaseResponse {
    #[serde(default)]
    pub has_release: bool,
    pub version: Option<String>,
    pub sha256: Option<String>,
    pub download_url: Option<String>,
}

/// Mengembalikan arsitektur CPU target kompilasi agent (`"x86_64"` atau `"x86"`).
pub fn current_agent_arch() -> &'static str {
    std::env::consts::ARCH
}

/// Memverifikasi header opsional `X-ITMS-SHA256` dari respons download terhadap `expected_sha`.
pub fn verify_response_sha256_header(
    headers: &HeaderMap,
    expected_sha: &str,
) -> Result<(), String> {
    if let Some(val) = headers.get("X-ITMS-SHA256") {
        let header_sha = val
            .to_str()
            .map_err(|_| "Header X-ITMS-SHA256 tidak valid (non-ASCII)".to_string())?
            .trim()
            .to_lowercase();
        if header_sha.len() != 64 || !header_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("Header X-ITMS-SHA256 tidak valid (harus 64 karakter hex)".to_string());
        }
        if header_sha != expected_sha.trim().to_lowercase() {
            return Err(format!(
                "Header X-ITMS-SHA256 tidak cocok dengan manifest (header={}, manifest={})",
                header_sha, expected_sha
            ));
        }
    }
    Ok(())
}

/// Parsing SemVer "v0.4.1" / "0.4.1" menjadi tuple (major, minor, patch)
pub fn parse_semver(version: &str) -> (u64, u64, u64) {
    let cleaned = version
        .trim()
        .trim_start_matches('v')
        .trim_start_matches('V');
    let base = cleaned.split(&['-', '+'][..]).next().unwrap_or(cleaned);
    let mut parts = base.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    (major, minor, patch)
}

/// Mengembalikan true jika `latest` lebih baru dari `current` secara SemVer
pub fn is_newer_version(latest: &str, current: &str) -> bool {
    parse_semver(latest) > parse_semver(current)
}

/// Menghitung hash SHA-256 hex (lowercase) dari sebuah file
pub fn compute_file_sha256(path: &Path) -> Result<String, std::io::Error> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex_str = String::with_capacity(64);
    for b in digest {
        hex_str.push_str(&format!("{:02x}", b));
    }
    Ok(hex_str)
}

/// Menggabungkan URL relatif download (e.g. `/network/api/agent/download/0.4.1/`) dengan origin dari `server_url`
pub fn resolve_download_url(server_url: &str, download_url: &str) -> String {
    let trimmed = download_url.trim();
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        return trimmed.to_string();
    }
    // Ambil origin (scheme://host[:port]) dari server_url
    if let Some(scheme_idx) = server_url.find("://") {
        let after_scheme = &server_url[scheme_idx + 3..];
        let origin_end = after_scheme
            .find('/')
            .map(|i| scheme_idx + 3 + i)
            .unwrap_or(server_url.len());
        let origin = &server_url[..origin_end];
        if trimmed.starts_with('/') {
            format!("{}{}", origin, trimmed)
        } else {
            format!("{}/{}", origin, trimmed)
        }
    } else {
        trimmed.to_string()
    }
}

/// Menghapus sisa file `.old` dan `.new` di sebelah binary saat daemon baru menyala
pub fn cleanup_old_binaries() {
    if let Ok(exe_path) = std::env::current_exe() {
        let old_path = append_extension(&exe_path, "old");
        if old_path.exists() {
            match fs::remove_file(&old_path) {
                Ok(_) => info!("OTA Cleanup: file binary lama {:?} berhasil dihapus.", old_path),
                Err(e) => warn!("OTA Cleanup: gagal menghapus {:?}: {}", old_path, e),
            }
        }
        let new_path = append_extension(&exe_path, "new");
        if new_path.exists() {
            let _ = fs::remove_file(&new_path);
        }
    }
}

fn append_extension(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".");
    s.push(suffix);
    PathBuf::from(s)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForceUpdateOutcome {
    /// Update ditemukan dan berhasil diterapkan (restart SCM dijadwalkan), atau sedang berjalan.
    Updating(String),
    /// Versi agent sudah paling baru (tidak ada rilis baru).
    UpToDate(String),
    /// Gagal memeriksa, mengunduh, memverifikasi, atau menerapkan update.
    Error(String),
}

impl ForceUpdateOutcome {
    pub fn status_str(&self) -> &'static str {
        match self {
            Self::Updating(_) => "updating",
            Self::UpToDate(_) => "up_to_date",
            Self::Error(_) => "error",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Updating(m) | Self::UpToDate(m) | Self::Error(m) => m,
        }
    }

    pub fn is_ok(&self) -> bool {
        !matches!(self, Self::Error(_))
    }
}

struct ResetBoolGuard<'a>(&'a AtomicBool);

impl Drop for ResetBoolGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

pub struct OtaUpdater {
    server_cfg: ServerConfig,
    machine_uuid: String,
    check_interval_secs: u64,
    client: reqwest::Client,
    updating: AtomicBool,
}

impl OtaUpdater {
    pub fn new(server_cfg: ServerConfig, machine_uuid: String, check_interval_secs: u64) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        Self {
            server_cfg,
            machine_uuid,
            check_interval_secs: check_interval_secs.max(300),
            client,
            updating: AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub fn set_updating_for_test(&self, val: bool) {
        self.updating.store(val, Ordering::SeqCst);
    }

    /// Langsung memicu pengecekan & eksekusi OTA updater tanpa menunggu timer interval.
    pub async fn trigger_update_now(
        &self,
        stop_signal: &Arc<AtomicBool>,
        stop_notify: &Arc<Notify>,
        exit_code: &Arc<AtomicU32>,
    ) -> ForceUpdateOutcome {
        if self
            .updating
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return ForceUpdateOutcome::Updating(
                "Proses pengecekan/pembaruan OTA sedang berjalan.".to_string(),
            );
        }
        let _guard = ResetBoolGuard(&self.updating);

        match self
            .check_and_apply_update(stop_signal, stop_notify, exit_code)
            .await
        {
            Ok(true) => ForceUpdateOutcome::Updating(
                "OTA update ditemukan dan berhasil diterapkan. Restart service dijadwalkan via Windows SCM Recovery."
                    .to_string(),
            ),
            Ok(false) => ForceUpdateOutcome::UpToDate(format!(
                "Versi agent (v{}) sudah paling baru.",
                env!("CARGO_PKG_VERSION")
            )),
            Err(e) => {
                warn!("Force OTA Check/Update gagal: {}", e);
                ForceUpdateOutcome::Error(format!("Gagal memeriksa/menerapkan OTA update: {}", e))
            }
        }
    }

    pub async fn run(
        &self,
        stop_signal: Arc<AtomicBool>,
        stop_notify: Arc<Notify>,
        exit_code: Arc<AtomicU32>,
    ) {
        info!(
            "OTA Auto-Updater aktif (versi saat ini: v{}, interval cek: {}s).",
            env!("CARGO_PKG_VERSION"),
            self.check_interval_secs
        );

        // Tunggu 60 detik setelah startup sebelum cek OTA pertama kali (bangun instan saat shutdown)
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = stop_notify.notified() => {
                info!("OTA Auto-Updater dihentikan.");
                return;
            }
        }

        while !stop_signal.load(Ordering::Relaxed) {
            if self
                .updating
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                let _guard = ResetBoolGuard(&self.updating);
                match self
                    .check_and_apply_update(&stop_signal, &stop_notify, &exit_code)
                    .await
                {
                    Ok(true) => {
                        info!("OTA Update diterapkan! Memicu shutdown cepat untuk restart SCM Recovery...");
                        break;
                    }
                    Ok(false) => {
                        debug!("OTA Check: versi agent sudah paling baru.");
                    }
                    Err(e) => {
                        warn!("OTA Check/Update gagal (akan dicoba lagi pada siklus berikutnya): {}", e);
                    }
                }
            } else {
                debug!("OTA Check timer dilewati karena proses OTA lain sedang berjalan.");
            }

            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(self.check_interval_secs)) => {}
                _ = stop_notify.notified() => break,
            }
        }
        info!("OTA Auto-Updater dihentikan.");
    }

    pub fn build_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Ok(key_val) = HeaderValue::from_str(&self.server_cfg.agent_key) {
            headers.insert("X-ITMS-Agent-Key", key_val.clone());
            headers.insert("X-ITMS-Agent-Token", key_val);
        }
        if let Ok(uuid_val) = HeaderValue::from_str(&self.machine_uuid) {
            headers.insert("X-Machine-UUID", uuid_val);
        }
        headers.insert("X-Agent-Arch", HeaderValue::from_static(current_agent_arch()));
        headers
    }

    /// Mengecek manifest terbaru; jika ada versi lebih baru, unduh, verifikasi SHA-256, smoke test,
    /// lakukan atomic rename swap, dan jadwalkan restart service bersih via Native SCM Recovery (ExitCode 42).
    async fn check_and_apply_update(
        &self,
        stop_signal: &Arc<AtomicBool>,
        stop_notify: &Arc<Notify>,
        exit_code: &Arc<AtomicU32>,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        let manifest_url = self.server_cfg.get_latest_release_url();
        let res = self
            .client
            .get(&manifest_url)
            .headers(self.build_headers())
            .send()
            .await?;

        if !res.status().is_success() {
            return Err(format!("Manifest HTTP {}", res.status()).into());
        }

        let manifest: LatestReleaseResponse = res.json().await?;
        if !manifest.has_release {
            return Ok(false);
        }

        let Some(latest_ver) = manifest.version.as_deref() else {
            return Ok(false);
        };
        let current_ver = env!("CARGO_PKG_VERSION");

        if !is_newer_version(latest_ver, current_ver) {
            return Ok(false);
        }

        let expected_sha = manifest
            .sha256
            .as_deref()
            .unwrap_or("")
            .trim()
            .to_lowercase();
        if expected_sha.len() != 64 {
            return Err("SHA-256 manifest tidak valid (harus 64 karakter hex)".into());
        }

        let Some(raw_dl_url) = manifest.download_url.as_deref() else {
            return Err("Manifest tidak menyertakan download_url".into());
        };
        let full_dl_url = resolve_download_url(&self.server_cfg.url, raw_dl_url);

        info!(
            "OTA Update ditemukan: v{} -> v{}. Mengunduh binary dari {}...",
            current_ver, latest_ver, full_dl_url
        );

        let exe_path = std::env::current_exe()?;
        let new_path = append_extension(&exe_path, "new");
        let old_path = append_extension(&exe_path, "old");

        // 1. Download binary ke file sementara `.new`
        let dl_res = self
            .client
            .get(&full_dl_url)
            .headers(self.build_headers())
            .send()
            .await?;
        if !dl_res.status().is_success() {
            return Err(format!("Download binary gagal: HTTP {}", dl_res.status()).into());
        }
        if let Err(e) = verify_response_sha256_header(dl_res.headers(), &expected_sha) {
            error!("OTA ABORT: {}", e);
            return Err(e.into());
        }
        let bytes = dl_res.bytes().await?;
        {
            let mut out = File::create(&new_path)?;
            out.write_all(&bytes)?;
            out.sync_all()?;
        }

        // 2. Verifikasi integritas SHA-256
        let actual_sha = compute_file_sha256(&new_path)?;
        if actual_sha != expected_sha {
            let _ = fs::remove_file(&new_path);
            error!(
                "OTA ABORT: SHA-256 tidak cocok! Expected={}, Actual={}",
                expected_sha, actual_sha
            );
            return Err("SHA-256 mismatch".into());
        }
        info!("OTA SHA-256 terverifikasi cocok ({}).", &actual_sha[..12]);

        // 3. Smoke test binary baru dengan `--version`
        let smoke = Command::new(&new_path).arg("--version").output();
        match smoke {
            Ok(out) if out.status.success() => {
                let ver_out = String::from_utf8_lossy(&out.stdout);
                if !ver_out.contains("itms-agents-daemon") {
                    let _ = fs::remove_file(&new_path);
                    return Err(format!("Smoke test output tidak valid: {}", ver_out).into());
                }
                info!("OTA Smoke Test LULUS: {}", ver_out.trim());
            }
            Ok(out) => {
                let _ = fs::remove_file(&new_path);
                return Err(format!("Smoke test gagal (exit={:?})", out.status.code()).into());
            }
            Err(e) => {
                let _ = fs::remove_file(&new_path);
                return Err(format!("Gagal menjalankan smoke test: {}", e).into());
            }
        }

        // 4. Atomic Rename Swap (Windows mengizinkan rename file .exe yang sedang berjalan)
        if old_path.exists() {
            let _ = fs::remove_file(&old_path);
        }
        fs::rename(&exe_path, &old_path)?;
        if let Err(e) = fs::rename(&new_path, &exe_path) {
            // Rollback jika rename tahap 2 gagal
            error!("OTA Swap gagal pada rename tahap 2: {}. Melakukan rollback...", e);
            let _ = fs::rename(&old_path, &exe_path);
            let _ = fs::remove_file(&new_path);
            return Err(format!("Atomic swap gagal: {}", e).into());
        }

        info!(
            "OTA Atomic Swap BERHASIL (v{} -> v{}). Memicu Native SCM Recovery (ExitCode={}) + detached fallback helper untuk {}...",
            current_ver, latest_ver, hardening::OTA_RESTART_EXIT_CODE, SERVICE_NAME
        );

        // 5. Dual-Layer OTA Restart Anti-Gagal (Zero `timeout /t`!):
        //    - Primary: Pastikan sc failure + failureflag 1 aktif, lalu exit dengan ServiceSpecific(42)
        //      agar Windows SCM secara native me-restart binary baru tepat 3 detik setelah berhenti penuh.
        //    - Fallback: Detached polling helper (CREATE_NO_WINDOW | DETACHED_PROCESS) yang polling
        //      `sc query` hingga STOPPED (maks 30s) lalu `sc start` dengan retry 3x.
        let _ = hardening::configure_service_recovery();
        hardening::spawn_detached_restart_helper();

        exit_code.store(hardening::OTA_RESTART_EXIT_CODE, Ordering::SeqCst);
        stop_signal.store(true, Ordering::SeqCst);
        stop_notify.notify_waiters();
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_semver_comparison() {
        assert!(is_newer_version("0.4.1", "0.4.0"));
        assert!(is_newer_version("v0.5.0", "0.4.9"));
        assert!(is_newer_version("1.0.0", "0.9.9"));
        assert!(!is_newer_version("0.4.0", "0.4.0"));
        assert!(!is_newer_version("0.3.9", "0.4.0"));
    }

    #[test]
    fn test_resolve_download_url() {
        assert_eq!(
            resolve_download_url(
                "https://itms.pmgcloud.my.id/network/api/telemetry/push/",
                "/network/api/agent/download/0.4.1/"
            ),
            "https://itms.pmgcloud.my.id/network/api/agent/download/0.4.1/"
        );
        assert_eq!(
            resolve_download_url(
                "http://127.0.0.1:8000/network/api/telemetry/push/",
                "https://cdn.example.com/agent.exe"
            ),
            "https://cdn.example.com/agent.exe"
        );
    }

    #[test]
    fn test_compute_file_sha256() {
        let tmp = std::env::temp_dir().join("itms_sha256_test.bin");
        fs::write(&tmp, b"abc").unwrap();
        let sha = compute_file_sha256(&tmp).unwrap();
        let _ = fs::remove_file(&tmp);
        // NIST standard test vector: sha256("abc")
        assert_eq!(sha.len(), 64);
        assert_eq!(
            sha,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn test_ota_headers_include_x_agent_arch_and_verify_sha256_header() {
        let server_cfg = ServerConfig {
            url: "https://itms.domain.com/network/api/telemetry/push/".to_string(),
            agent_key: "agent-key-123".to_string(),
            logs_url: None,
            flusher_interval_secs: 60,
            batch_size: 100,
            request_timeout_secs: 15,
        };
        let updater = OtaUpdater::new(server_cfg, "UUID-ARCH-TEST".to_string(), 3600);
        let headers = updater.build_headers();

        assert_eq!(
            headers.get("X-Agent-Arch").and_then(|v| v.to_str().ok()),
            Some(std::env::consts::ARCH)
        );
        assert_eq!(
            headers.get("X-ITMS-Agent-Key").and_then(|v| v.to_str().ok()),
            Some("agent-key-123")
        );
        assert_eq!(
            headers.get("X-Machine-UUID").and_then(|v| v.to_str().ok()),
            Some("UUID-ARCH-TEST")
        );

        // Verifikasi header X-ITMS-SHA256 ketat
        let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert("X-ITMS-SHA256", HeaderValue::from_static(expected));
        assert!(verify_response_sha256_header(&ok_headers, expected).is_ok());

        // Header tidak ada -> tetap Ok (fallback ke verifikasi body vs manifest)
        assert!(verify_response_sha256_header(&HeaderMap::new(), expected).is_ok());

        // Header mismatch -> wajib Err
        let mut bad_headers = HeaderMap::new();
        bad_headers.insert(
            "X-ITMS-SHA256",
            HeaderValue::from_static(
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        );
        assert!(verify_response_sha256_header(&bad_headers, expected).is_err());

        // Header invalid format -> wajib Err
        let mut invalid_headers = HeaderMap::new();
        invalid_headers.insert("X-ITMS-SHA256", HeaderValue::from_static("not-a-sha256"));
        assert!(verify_response_sha256_header(&invalid_headers, expected).is_err());
    }
}
