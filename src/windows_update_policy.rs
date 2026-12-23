use crate::config::{normalize_windows_update_mode, PolicyConfig};
use crate::hardening::CREATE_NO_WINDOW;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::process::Command;
use tracing::{debug, info, warn};
use windows::core::PCWSTR;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE,
};

pub const WU_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
pub const WU_AU_POLICY_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";

/// Service Windows Update yang dikelola oleh policy (idempotent jika salah satu tidak ada di versi Windows tertentu).
const WU_SERVICES: &[&str] = &["wuauserv", "UsoSvc"];

/// Service yang dibutuhkan Windows Update Agent (WUA) saat operasi `SCAN_PATCHES` / `INSTALL_PATCHES`.
pub const PATCH_REQUIRED_SERVICES: &[&str] = &["wuauserv", "BITS", "UsoSvc"];

/// Scheduled Tasks UpdateOrchestrator yang dapat memicu scan/reboot otomatis liar.
const UPDATE_ORCHESTRATOR_TASKS: &[&str] = &[
    r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
    r"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task",
    r"\Microsoft\Windows\UpdateOrchestrator\Reboot",
    r"\Microsoft\Windows\UpdateOrchestrator\Reboot_AC",
    r"\Microsoft\Windows\UpdateOrchestrator\Reboot_Battery",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsUpdateMode {
    /// Perilaku standar Windows Update (Auto-Revert Simetris).
    Default,
    /// Adopsi Sledgehammer / WUMT Mode: blokir auto-download, auto-install, auto-reboot liar,
    /// namun tetap memungkinkan Patch Management (WUA) terkontrol di masa depan.
    ManagedManual,
    /// Kunci total Windows Update (untuk PC kasir / produksi / kiosk).
    FullBlock,
}

impl WindowsUpdateMode {
    pub fn from_config_str(raw: &str) -> Self {
        let trimmed = raw.trim();
        let normalized = normalize_windows_update_mode(trimmed);
        if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(normalized) {
            warn!(
                "windows_update_mode '{}' tidak dikenali; fallback aman ke '{}'.",
                raw, normalized
            );
        }
        match normalized {
            "managed_manual" => Self::ManagedManual,
            "full_block" => Self::FullBlock,
            _ => Self::Default,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::ManagedManual => "managed_manual",
            Self::FullBlock => "full_block",
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn set_hklm_dword(subkey: &str, value_name: &str, data: u32) -> Result<(), String> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey = HKEY::default();

        let create_err = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut hkey,
            None,
        );
        if create_err.is_err() {
            return Err(format!("RegCreateKeyExW({}) gagal: {:?}", subkey, create_err));
        }

        let bytes = data.to_le_bytes();
        let set_err = RegSetValueExW(hkey, PCWSTR(value_w.as_ptr()), 0, REG_DWORD, Some(&bytes));
        let _ = RegCloseKey(hkey);

        if set_err.is_err() {
            return Err(format!(
                "RegSetValueExW({}\\{}) gagal: {:?}",
                subkey, value_name, set_err
            ));
        }
        Ok(())
    }
}

fn delete_hklm_value(subkey: &str, value_name: &str) {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_WRITE,
            &mut hkey,
        )
        .is_ok()
        {
            let _ = RegDeleteValueW(hkey, PCWSTR(value_w.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
}

/// Mengubah start type Windows Service secara idempotent (`"demand"` = Manual / DEMAND_START, `"disabled"` = DISABLED).
/// Mengembalikan `true` jika `sc.exe config` berhasil; bila gagal, mencatat warning agar mudah didiagnosis.
fn set_service_start_type(service_name: &str, start_type: &str) -> bool {
    match Command::new("sc.exe")
        .args(["config", service_name, "start=", start_type])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                debug!("sc config {} start= {} sukses.", service_name, start_type);
                true
            } else {
                let stdout = String::from_utf8_lossy(&out.stdout);
                let stderr = String::from_utf8_lossy(&out.stderr);
                warn!(
                    "sc config {} start= {} gagal (exit {:?}): {} {}",
                    service_name,
                    start_type,
                    out.status.code(),
                    stdout.trim(),
                    stderr.trim()
                );
                false
            }
        }
        Err(e) => {
            warn!(
                "Gagal mengeksekusi sc.exe config untuk service {}: {}",
                service_name, e
            );
            false
        }
    }
}

/// Fallback via PowerShell `Set-Service -StartupType Manual` apabila `sc.exe config` gagal
/// (misalnya karena izin/state SCM tertentu).
fn set_service_manual_via_powershell(service_name: &str) -> bool {
    let ps_cmd = format!(
        "Set-Service -Name '{}' -StartupType Manual -ErrorAction Stop",
        service_name
    );
    match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_cmd,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                info!(
                    "Fallback PowerShell Set-Service {} -StartupType Manual sukses.",
                    service_name
                );
                true
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                warn!(
                    "Fallback PowerShell Set-Service {} gagal (exit {:?}): {}",
                    service_name,
                    out.status.code(),
                    stderr.trim()
                );
                false
            }
        }
        Err(e) => {
            warn!(
                "Gagal menjalankan PowerShell Set-Service untuk {}: {}",
                service_name, e
            );
            false
        }
    }
}

/// Menjalankan Windows Service via `sc.exe start` dengan fallback PowerShell `Start-Service`
/// jika gagal (kecuali bila service sudah berjalan / exit 1056).
fn start_service_with_fallback(service_name: &str) {
    match Command::new("sc.exe")
        .args(["start", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let code = out.status.code().unwrap_or(-1);
            if out.status.success() || code == 1056 {
                debug!(
                    "Service {} dijalankan/sudah berjalan (sc start exit {}).",
                    service_name, code
                );
                return;
            }
            let stdout = String::from_utf8_lossy(&out.stdout);
            let stderr = String::from_utf8_lossy(&out.stderr);
            warn!(
                "sc start {} gagal (exit {}): {} {} — mencoba fallback PowerShell Start-Service...",
                service_name,
                code,
                stdout.trim(),
                stderr.trim()
            );
        }
        Err(e) => {
            warn!(
                "Gagal mengeksekusi sc.exe start untuk {}: {} — mencoba fallback PowerShell...",
                service_name, e
            );
        }
    }

    let ps_cmd = format!(
        "Set-Service -Name '{}' -StartupType Manual -ErrorAction SilentlyContinue; Start-Service -Name '{}' -ErrorAction Stop",
        service_name, service_name
    );
    match Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &ps_cmd,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                info!("Fallback PowerShell Start-Service {} sukses.", service_name);
            } else {
                let stderr = String::from_utf8_lossy(&out.stderr);
                warn!(
                    "Fallback PowerShell Start-Service {} gagal (exit {:?}): {}",
                    service_name,
                    out.status.code(),
                    stderr.trim()
                );
            }
        }
        Err(e) => {
            warn!(
                "Gagal menjalankan PowerShell Start-Service untuk {}: {}",
                service_name, e
            );
        }
    }
}

/// Menghentikan Windows Service secara idempotent (tidak error jika sudah berhenti atau tidak ada).
fn stop_service_if_running(service_name: &str) {
    match Command::new("sc.exe")
        .args(["stop", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            if out.status.success() {
                debug!("Service {} berhasil dihentikan.", service_name);
            } else {
                let stdout = String::from_utf8_lossy(&out.stdout);
                debug!(
                    "sc stop {} dilewati (mungkin sudah berhenti/tidak ada, exit {:?}): {}",
                    service_name,
                    out.status.code(),
                    stdout.trim()
                );
            }
        }
        Err(e) => {
            warn!(
                "Gagal mengeksekusi sc.exe stop untuk service {}: {}",
                service_name, e
            );
        }
    }
}

/// Mengaktifkan (`/ENABLE`) atau menonaktifkan (`/DISABLE`) daftar Scheduled Task `UpdateOrchestrator`.
fn set_update_orchestrator_tasks_enabled(enable: bool) {
    let flag = if enable { "/ENABLE" } else { "/DISABLE" };
    for task_name in UPDATE_ORCHESTRATOR_TASKS {
        match Command::new("schtasks.exe")
            .args(["/Change", "/TN", task_name, flag])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            Ok(out) => {
                if out.status.success() {
                    debug!("Scheduled Task {} berhasil di-set {}.", task_name, flag);
                } else {
                    let stderr = String::from_utf8_lossy(&out.stderr);
                    debug!(
                        "Scheduled Task {} {} dilewati (mungkin tidak ada di versi Windows ini): {}",
                        task_name,
                        flag,
                        stderr.trim()
                    );
                }
            }
            Err(e) => {
                warn!(
                    "Gagal mengeksekusi schtasks.exe untuk {}: {}",
                    task_name, e
                );
            }
        }
    }
}

/// Menerapkan kebijakan `block_driver_updates` secara simetris:
/// - `true`  -> set `ExcludeWUDriversInQualityUpdate = 1` pada `HKLM\...\WindowsUpdate`
/// - `false` -> hapus value `ExcludeWUDriversInQualityUpdate`
fn apply_driver_update_policy(block_driver_updates: bool) {
    if block_driver_updates {
        if let Err(e) = set_hklm_dword(WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate", 1) {
            warn!(
                "Windows Update Policy gagal menulis ExcludeWUDriversInQualityUpdate=1: {}",
                e
            );
        }
    } else {
        delete_hklm_value(WU_POLICY_KEY, "ExcludeWUDriversInQualityUpdate");
    }
}

/// Menerapkan kebijakan Windows Update (Adopsi Sledgehammer / WUMT + Auto-Revert Simetris)
/// berdasarkan `PolicyConfig` aktif. Dipanggil saat startup daemon dan secara live saat
/// menerima `policy_config` baru dari server ITMS.
pub fn enforce_windows_update_policy(policy_cfg: &PolicyConfig) {
    let mode = WindowsUpdateMode::from_config_str(&policy_cfg.windows_update_mode);

    // 1. Kebijakan Driver Updates berlaku simetris di seluruh mode
    apply_driver_update_policy(policy_cfg.block_driver_updates);

    // 2. Terapkan mode utama Windows Update
    match mode {
        WindowsUpdateMode::Default => {
            // Auto-Revert Simetris: hapus seluruh Registry AU yang pernah kita pasang
            delete_hklm_value(WU_AU_POLICY_KEY, "NoAutoUpdate");
            delete_hklm_value(WU_AU_POLICY_KEY, "AUOptions");
            delete_hklm_value(WU_AU_POLICY_KEY, "NoAutoRebootWithLoggedOnUsers");

            // Kembalikan start type wuauserv & UsoSvc ke DEMAND_START (Manual)
            for svc in WU_SERVICES {
                set_service_start_type(svc, "demand");
            }

            // Aktifkan kembali Scheduled Task UpdateOrchestrator
            set_update_orchestrator_tasks_enabled(true);

            info!(
                "Windows Update Policy: mode='{}' (Auto-Revert Simetris diterapkan; block_driver_updates={}).",
                mode.as_str(),
                policy_cfg.block_driver_updates
            );
        }
        WindowsUpdateMode::ManagedManual => {
            // WUMT / Sledgehammer Mode: blokir auto-download, auto-install, auto-reboot liar
            let mut failed = 0usize;
            for (name, val) in [
                ("NoAutoUpdate", 1u32),
                ("AUOptions", 2u32),
                ("NoAutoRebootWithLoggedOnUsers", 1u32),
            ] {
                if let Err(e) = set_hklm_dword(WU_AU_POLICY_KEY, name, val) {
                    warn!("Windows Update Policy gagal menulis {}={}: {}", name, val, e);
                    failed += 1;
                }
            }

            // Nonaktifkan auto-trigger task UpdateOrchestrator (Schedule Scan / Reboot)
            set_update_orchestrator_tasks_enabled(false);

            // Jaga agar wuauserv & UsoSvc dalam mode Manual (DEMAND_START) agar WUA terkontrol tetap bisa jalan,
            // dan hentikan wuauserv jika sedang berjalan liar di luar patch window.
            for svc in WU_SERVICES {
                set_service_start_type(svc, "demand");
            }
            stop_service_if_running("wuauserv");

            info!(
                "Windows Update Policy: mode='{}' (WUMT/Sledgehammer diterapkan; block_driver_updates={}, reg_errors={}).",
                mode.as_str(),
                policy_cfg.block_driver_updates,
                failed
            );
        }
        WindowsUpdateMode::FullBlock => {
            // Terapkan seluruh kebijakan managed_manual (Registry + Disable Scheduled Task)
            let mut failed = 0usize;
            for (name, val) in [
                ("NoAutoUpdate", 1u32),
                ("AUOptions", 2u32),
                ("NoAutoRebootWithLoggedOnUsers", 1u32),
            ] {
                if let Err(e) = set_hklm_dword(WU_AU_POLICY_KEY, name, val) {
                    warn!("Windows Update Policy gagal menulis {}={}: {}", name, val, e);
                    failed += 1;
                }
            }

            set_update_orchestrator_tasks_enabled(false);

            // Kunci total service wuauserv & UsoSvc -> DISABLED dan hentikan servicenya
            for svc in WU_SERVICES {
                set_service_start_type(svc, "disabled");
                stop_service_if_running(svc);
            }

            info!(
                "Windows Update Policy: mode='{}' (Full Block diterapkan; wuauserv & UsoSvc DISABLED; block_driver_updates={}, reg_errors={}).",
                mode.as_str(),
                policy_cfg.block_driver_updates,
                failed
            );
        }
    }
}

/// Alias publik untuk `enforce_windows_update_policy` (digunakan oleh `patch_scanner`
/// untuk melakukan re-lock WUMT/Full Block setelah operasi scan/install selesai).
pub fn apply_windows_update_policy(policy_cfg: &PolicyConfig) {
    enforce_windows_update_policy(policy_cfg);
}

/// Memeriksa apakah Windows Service tertentu saat ini dalam status `RUNNING`.
pub fn is_service_running(service_name: &str) -> bool {
    match Command::new("sc.exe")
        .args(["query", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            stdout.contains("RUNNING")
        }
        Err(_) => false,
    }
}

/// Memeriksa apakah service `wuauserv` saat ini dalam status `RUNNING`.
pub fn is_wuauserv_running() -> bool {
    is_service_running("wuauserv")
}

/// Membuka kunci sementara seluruh service yang dibutuhkan Windows Update Agent
/// (`wuauserv`, `BITS`, `UsoSvc`):
/// 1. Mengubah StartType ketiga service ke `Manual` (`demand`) via `sc.exe config` + fallback PowerShell `Set-Service`.
/// 2. Menjalankan `wuauserv` dan `BITS` via `sc.exe start` + fallback PowerShell `Start-Service`.
/// 3. Menunggu (polling) hingga `wuauserv` benar-benar `RUNNING` (maks 10 detik) sebelum WUA dipanggil.
///
/// Pemanggil WAJIB memanggil `apply_windows_update_policy` setelah selesai untuk melakukan re-lock.
/// Mengembalikan `true` jika `wuauserv` terkonfirmasi `RUNNING`.
pub fn temporary_unlock_for_patch() -> bool {
    info!("WUMT Temporary Unlock: mengaktifkan sementara service wuauserv, BITS, dan UsoSvc (start=demand)...");

    // 1. Set wuauserv, BITS, dan UsoSvc ke Manual (demand)
    for svc in PATCH_REQUIRED_SERVICES {
        if !set_service_start_type(svc, "demand") {
            let _ = set_service_manual_via_powershell(svc);
        }
    }

    // 2. Jalankan BITS (jika belum running) dan wuauserv
    if !is_service_running("BITS") {
        start_service_with_fallback("BITS");
    }
    if !is_service_running("wuauserv") {
        start_service_with_fallback("wuauserv");
    }

    // 3. Polling tunggu hingga wuauserv benar-benar RUNNING (timeout maks 10 detik = 20 x 500ms)
    for attempt in 1..=20 {
        if is_wuauserv_running() {
            info!(
                "WUMT Temporary Unlock: service wuauserv terkonfirmasi RUNNING (percobaan {}/20).",
                attempt
            );
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    // Jika masih belum RUNNING setelah 10 detik, catat status detail untuk diagnostik
    let query_out = Command::new("sc.exe")
        .args(["query", "wuauserv"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|e| format!("sc query error: {}", e));
    warn!(
        "WUMT Temporary Unlock: wuauserv belum berstatus RUNNING setelah 10 detik. Status: {}",
        query_out
    );
    false
}

/// Alias kompatibilitas untuk `temporary_unlock_for_patch`.
#[allow(dead_code)]
pub fn temporarily_unlock_wuauserv() {
    let _ = temporary_unlock_for_patch();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_windows_update_mode_parsing_and_normalization() {
        assert_eq!(
            WindowsUpdateMode::from_config_str("default"),
            WindowsUpdateMode::Default
        );
        assert_eq!(
            WindowsUpdateMode::from_config_str("managed_manual"),
            WindowsUpdateMode::ManagedManual
        );
        assert_eq!(
            WindowsUpdateMode::from_config_str("  MANAGED_MANUAL  "),
            WindowsUpdateMode::ManagedManual
        );
        assert_eq!(
            WindowsUpdateMode::from_config_str("full_block"),
            WindowsUpdateMode::FullBlock
        );
        assert_eq!(
            WindowsUpdateMode::from_config_str("Full_Block"),
            WindowsUpdateMode::FullBlock
        );
        // Unknown or empty values must safely fall back to Default
        assert_eq!(
            WindowsUpdateMode::from_config_str(""),
            WindowsUpdateMode::Default
        );
        assert_eq!(
            WindowsUpdateMode::from_config_str("invalid_mode"),
            WindowsUpdateMode::Default
        );
        assert_eq!(WindowsUpdateMode::Default.as_str(), "default");
        assert_eq!(WindowsUpdateMode::ManagedManual.as_str(), "managed_manual");
        assert_eq!(WindowsUpdateMode::FullBlock.as_str(), "full_block");
    }

    #[test]
    fn test_patch_required_services_list() {
        assert!(PATCH_REQUIRED_SERVICES.contains(&"wuauserv"));
        assert!(PATCH_REQUIRED_SERVICES.contains(&"BITS"));
        assert!(PATCH_REQUIRED_SERVICES.contains(&"UsoSvc"));
    }
}
