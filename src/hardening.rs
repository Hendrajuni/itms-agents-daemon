use crate::service::SERVICE_NAME;
use sha2::{Digest, Sha256};
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

pub const CREATE_NO_WINDOW: u32 = 0x08000000;
pub const DETACHED_PROCESS: u32 = 0x00000008;

/// Kode exit khusus untuk memicu Native Windows SCM Recovery saat OTA restart.
pub const OTA_RESTART_EXIT_CODE: u32 = 42;

pub const WATCHDOG_TASK_NAME: &str = "ITMSAgentWatchdog";
pub const MAINTENANCE_LOCK_PATH: &str = r"C:\ProgramData\ITMS\maintenance.lock";
pub const SECURITY_CACHE_PATH: &str = r"C:\ProgramData\ITMS\security.dat";

/// SDDL Terkunci (Opsi 2 Strict Enterprise):
/// - SY (LocalSystem): GA (Full Control)
/// - BA (Administrators), IU (Interactive Users), SU (Service Users): CCLCSWLOCRRC (Query/Read Only)
///   Hak WP (Stop), DC (Change Config / Disable), dan SD (Delete) DICABUT dari BA/IU/SU.
pub const SDDL_LOCKED: &str =
    "D:(A;;GA;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

/// SDDL Default Windows (Unlocked) agar Admin IT bisa stop/config/delete secara normal saat maintenance/uninstall.
pub const SDDL_UNLOCKED: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

const HASH_ITERATIONS: u32 = 100_000;

/// Level 1 (Generik): Konfigurasi Windows Service Recovery (`sc failure` + opsional `sc failureflag 1`).
pub fn configure_service_recovery_for(
    service_name: &str,
    actions: &str,
    set_failure_flag: bool,
) -> Result<(), String> {
    let out1 = Command::new("sc.exe")
        .args([
            "failure",
            service_name,
            "reset=",
            "86400",
            "actions=",
            actions,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Gagal menjalankan sc failure pada {}: {}", service_name, e))?;

    if !out1.status.success() {
        let msg = String::from_utf8_lossy(&out1.stdout);
        return Err(format!("sc failure {} gagal: {}", service_name, msg.trim()));
    }

    if set_failure_flag {
        let out2 = Command::new("sc.exe")
            .args(["failureflag", service_name, "1"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Gagal menjalankan sc failureflag pada {}: {}", service_name, e))?;

        if !out2.status.success() {
            let msg = String::from_utf8_lossy(&out2.stdout);
            return Err(format!("sc failureflag {} gagal: {}", service_name, msg.trim()));
        }
    }

    Ok(())
}

/// Level 1: Konfigurasi Windows Service Recovery (`sc failure` + `sc failureflag 1`) untuk `ITMSAgentService`.
pub fn configure_service_recovery() -> Result<(), String> {
    configure_service_recovery_for(SERVICE_NAME, "restart/3000/restart/10000/restart/30000", true)
}

/// Level 3 (Generik): Terapkan SDDL DACL Lock pada Windows Service tertentu (`SY`=Full Control, `BA`/`IU`/`SU`=Read Only).
pub fn apply_sddl_lock_for_service(service_name: &str) -> Result<(), String> {
    let out = Command::new("sc.exe")
        .args(["sdset", service_name, SDDL_LOCKED])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Gagal menjalankan sc sdset (lock) pada {}: {}", service_name, e))?;

    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout);
        return Err(format!("sc sdset lock {} gagal: {}", service_name, msg.trim()));
    }
    Ok(())
}

/// Level 3: Terapkan SDDL DACL Lock pada `ITMSAgentService`.
pub fn apply_sddl_lock() -> Result<(), String> {
    apply_sddl_lock_for_service(SERVICE_NAME)
}

/// Membuka kunci SDDL ke default Windows (hanya dipanggil saat Authorized Maintenance / Uninstall / Emergency Unlock).
pub fn unlock_sddl() -> Result<(), String> {
    let out = Command::new("sc.exe")
        .args(["sdset", SERVICE_NAME, SDDL_UNLOCKED])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Gagal menjalankan sc sdset (unlock): {}", e))?;

    if !out.status.success() {
        let msg = String::from_utf8_lossy(&out.stdout);
        return Err(format!("sc sdset unlock gagal: {}", msg.trim()));
    }
    Ok(())
}

/// Mengecek apakah SDDL string menunjukkan kondisi terkunci (BA tidak memiliki WP/DC/SD).
pub fn parse_sddl_is_locked(sddl: &str) -> bool {
    let upper = sddl.to_uppercase();
    // Cari ACE untuk BA (Built-in Administrators)
    for ace in upper.split('(') {
        if let Some(body) = ace.split(')').next() {
            let parts: Vec<&str> = body.split(';').collect();
            if parts.len() >= 6 && parts[0] == "A" && parts[5].trim() == "BA" {
                let rights = parts[2];
                // Terkunci jika BA tidak punya WP (Stop), DC (ChangeConfig), SD (Delete), maupun GA (GenericAll)
                let has_tamper_rights = rights.contains("WP")
                    || rights.contains("DC")
                    || rights.contains("SD")
                    || rights.contains("GA");
                return !has_tamper_rights;
            }
        }
    }
    false
}

/// Mengecek status SDDL lock live pada Windows SCM untuk service tertentu.
pub fn is_sddl_locked_for_service(service_name: &str) -> bool {
    let Ok(out) = Command::new("sc.exe")
        .args(["sdshow", service_name])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_sddl_is_locked(&stdout)
}

/// Mengecek status SDDL lock live pada Windows SCM untuk `ITMSAgentService`.
pub fn is_sddl_locked() -> bool {
    is_sddl_locked_for_service(SERVICE_NAME)
}

/// Mengecek apakah file penanda `maintenance.lock` sedang aktif.
pub fn is_maintenance_mode() -> bool {
    Path::new(MAINTENANCE_LOCK_PATH).exists()
}

/// Membuat file penanda `C:\ProgramData\ITMS\maintenance.lock` dengan ACL khusus `SYSTEM`.
pub fn enter_maintenance_mode() -> Result<(), String> {
    let lock_path = Path::new(MAINTENANCE_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder maintenance.lock: {}", e))?;
    }
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    fs::write(lock_path, format!("authorized_maintenance_ts={}\n", ts))
        .map_err(|e| format!("Gagal menulis maintenance.lock: {}", e))?;

    // Kunci ACL file agar hanya NT AUTHORITY\SYSTEM yang memiliki akses penuh
    let _ = Command::new("icacls.exe")
        .args([
            MAINTENANCE_LOCK_PATH,
            "/inheritance:r",
            "/grant:r",
            "SYSTEM:(F)",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    Ok(())
}

/// Menghapus file penanda `maintenance.lock`.
pub fn clear_maintenance_mode() -> Result<(), String> {
    let lock_path = Path::new(MAINTENANCE_LOCK_PATH);
    if lock_path.exists() {
        fs::remove_file(lock_path)
            .map_err(|e| format!("Gagal menghapus maintenance.lock: {}", e))?;
    }
    Ok(())
}

/// Level 4: Mendaftarkan Windows Scheduled Task `ITMSAgentWatchdog` (`NT AUTHORITY\SYSTEM`,
/// jalan setiap 5 menit + OnStart) yang memanggil `itms-agents-daemon.exe watchdog-check`.
pub fn ensure_watchdog_task() -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Gagal mendapatkan path executable: {}", e))?;
    let exe_str = exe_path.to_string_lossy().replace('\'', "''");

    // Menggunakan PowerShell ScheduledTasks (idempoten, mendukung dual trigger: AtStartup + Repetisi 5 menit)
    let ps_script = format!(
        "$action = New-ScheduledTaskAction -Execute '{}' -Argument 'watchdog-check'; \
         $t1 = New-ScheduledTaskTrigger -AtStartup; \
         $t2 = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Days 3650); \
         $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' -LogonType ServiceAccount -RunLevel Highest; \
         $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 2); \
         Register-ScheduledTask -TaskName '{}' -Action $action -Trigger @($t1, $t2) -Principal $principal -Settings $settings -Force | Out-Null",
        exe_str, WATCHDOG_TASK_NAME
    );

    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Gagal mendaftarkan Scheduled Task Watchdog: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!("Register-ScheduledTask gagal: {}", stderr.trim()));
    }
    Ok(())
}

/// Menghapus Scheduled Task `ITMSAgentWatchdog`.
pub fn remove_watchdog_task() -> Result<(), String> {
    let out = Command::new("schtasks.exe")
        .args(["/Delete", "/TN", WATCHDOG_TASK_NAME, "/F"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("Gagal menghapus Scheduled Task Watchdog: {}", e))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        // Jika memang belum ada, anggap sukses
        if !stderr.to_lowercase().contains("cannot find") {
            debug!("schtasks /Delete output: {}", stderr.trim());
        }
    }
    Ok(())
}

/// Mengecek apakah Scheduled Task `ITMSAgentWatchdog` terdaftar.
pub fn is_watchdog_active() -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", WATCHDOG_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

/// Mengecek status service `ITMSAgentService` ("Running" / "Stopped" / "Not Installed").
pub fn query_service_state() -> String {
    let Ok(out) = Command::new("sc.exe")
        .args(["query", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return "Unknown".to_string();
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || stdout.contains("1060") {
        return "Not Installed".to_string();
    }
    if stdout.contains("RUNNING") {
        "Running".to_string()
    } else if stdout.contains("START_PENDING") {
        "Starting".to_string()
    } else if stdout.contains("STOP_PENDING") {
        "Stopping".to_string()
    } else {
        "Stopped".to_string()
    }
}

/// Self-Configuring Hardening Idempoten (Zero-Reinstall).
/// Dipanggil otomatis saat startup Windows Service.
pub fn ensure_enterprise_hardening() {
    info!("Menerapkan Enterprise Tamper Protection (Opsi 2 — Self-Configuring)...");

    // Jika service berhasil menyala, hapus stale maintenance.lock
    if is_maintenance_mode() {
        let _ = clear_maintenance_mode();
    }

    if let Err(e) = configure_service_recovery() {
        warn!("Hardening Level 1 (sc failure) peringatan: {}", e);
    } else {
        info!("Hardening Level 1 aktif: Windows Service Recovery (restart 3s/10s/30s + failureflag=1).");
    }

    if let Err(e) = apply_sddl_lock() {
        warn!("Hardening Level 3 (SDDL Lock) peringatan: {}", e);
    } else {
        info!("Hardening Level 3 aktif: SDDL DACL Lockdown pada {}.", SERVICE_NAME);
    }

    if let Err(e) = ensure_watchdog_task() {
        warn!("Hardening Level 4 (Watchdog Task) peringatan: {}", e);
    } else {
        info!("Hardening Level 4 aktif: Scheduled Task '{}' (SYSTEM, tiap 5 menit + OnStart).", WATCHDOG_TASK_NAME);
    }
}

/// Subcommand `itms-agents-daemon.exe watchdog-check` (dijalankan oleh Scheduled Task sebagai SYSTEM).
pub fn run_watchdog_check() {
    if is_maintenance_mode() {
        info!("Watchdog: maintenance.lock terdeteksi (Authorized Maintenance). Melewati auto-start.");
        return;
    }

    // 1. Pastikan StartType = AUTO_START
    if let Ok(out) = Command::new("sc.exe")
        .args(["qc", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        if !stdout.contains("AUTO_START") && out.status.success() {
            warn!("Watchdog: StartType {} bukan AUTO_START! Memulihkan ke Automatic...", SERVICE_NAME);
            let _ = Command::new("sc.exe")
                .args(["config", SERVICE_NAME, "start=", "auto"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
        }
    }

    // 2. Pulihkan Service Recovery & SDDL Lock jika sempat diubah
    let _ = configure_service_recovery();
    if !is_sddl_locked() {
        warn!("Watchdog: SDDL Lock {} terdeteksi terbuka! Mengunci ulang...", SERVICE_NAME);
        let _ = apply_sddl_lock();
    }

    // 3. Jika service tidak RUNNING, nyalakan kembali
    let state = query_service_state();
    if state != "Running" && state != "Starting" && state != "Not Installed" {
        warn!("Watchdog: Service {} berstatus '{}'! Memaksa start ulang...", SERVICE_NAME, state);
        let _ = Command::new("sc.exe")
            .args(["start", SERVICE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
    }
}

/// Subcommand darurat `itms-agents-daemon.exe emergency-unlock` (dijalankan via `PsExec -s`).
pub fn run_emergency_unlock() {
    println!("======================================================");
    println!("  ITMS Agent Emergency Unlock (Offline SYSTEM Recovery)");
    println!("======================================================");

    match enter_maintenance_mode() {
        Ok(_) => println!("[OK] maintenance.lock dibuat (Watchdog dijeda)."),
        Err(e) => println!("[WARN] Gagal membuat maintenance.lock: {}", e),
    }

    match remove_watchdog_task() {
        Ok(_) => println!("[OK] Scheduled Task '{}' dihapus.", WATCHDOG_TASK_NAME),
        Err(e) => println!("[WARN] Gagal menghapus Watchdog Task: {}", e),
    }

    match unlock_sddl() {
        Ok(_) => println!("[OK] SDDL Lock pada '{}' dibuka ke default Windows.", SERVICE_NAME),
        Err(e) => println!("[ERR] Gagal membuka SDDL Lock (pastikan dijalankan sebagai SYSTEM via PsExec -s): {}", e),
    }

    let _ = Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    println!("[INFO] Perintah stop dikirim ke {}. Anda kini dapat mengelola service secara manual.", SERVICE_NAME);
}

/// Fallback OTA Restart Helper (Detached, Zero `timeout /t`):
/// Melakukan loop polling `sc query` tiap 1 detik (maks 30 detik) sampai status STOPPED,
/// memberi waktu 4 detik agar Native SCM Recovery bekerja duluan, lalu `sc start` dengan retry 3x jika masih STOPPED.
pub fn spawn_detached_restart_helper() {
    let ps_cmd = format!(
        "$svc = '{svc}'; \
         for ($i = 0; $i -lt 30; $i++) {{ \
           $q = (sc.exe query $svc | Out-String); \
           if ($q -match 'STOPPED') {{ break }} \
           Start-Sleep -Seconds 1; \
         }}; \
         Start-Sleep -Seconds 4; \
         for ($r = 0; $r -lt 3; $r++) {{ \
           $q = (sc.exe query $svc | Out-String); \
           if ($q -match 'RUNNING') {{ break }} \
           sc.exe start $svc | Out-Null; \
           Start-Sleep -Seconds 3; \
         }}",
        svc = SERVICE_NAME
    );

    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", &ps_cmd])
        .creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS)
        .spawn();
}

// ============================================================================
// CRYPTOGRAPHIC PASSWORD HASHING (Salted Iterated SHA-256, Constant-Time Verify)
// Format: `sha256-iter$100000$<32-char-salt-hex>$<64-char-hash-hex>`
// Juga mendukung format interoperabilitas: `sha256$<salt>$<64-char-hash-hex>`
// ============================================================================

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_salt_hex() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(format!("{:?}", std::thread::current().id()).as_bytes());
    let digest = hasher.finalize();
    bytes_to_hex(&digest[..16]) // 128-bit salt (32 hex chars)
}

fn compute_iterated_sha256(password: &str, salt: &str, iterations: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    let mut acc = hasher.finalize();

    for _ in 1..iterations {
        let mut h = Sha256::new();
        h.update(acc);
        h.update(salt.as_bytes());
        acc = h.finalize();
    }
    bytes_to_hex(&acc)
}

/// Menghasilkan hash password aman (salted 100.000-round SHA-256).
pub fn hash_admin_password(password: &str) -> String {
    let salt = generate_salt_hex();
    let hash = compute_iterated_sha256(password, &salt, HASH_ITERATIONS);
    format!("sha256-iter${}${}${}", HASH_ITERATIONS, salt, hash)
}

/// Memvalidasi apakah string hash memiliki format `sha256-iter$<iters>$<salt>$<64-hex>` yang valid.
pub fn is_valid_admin_password_hash(raw: &str) -> bool {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split('$').collect();
    match parts.as_slice() {
        ["sha256-iter", iter_str, salt, hex_hash] => {
            let valid_iter = iter_str
                .parse::<u32>()
                .map(|i| i > 0 && i <= 5_000_000)
                .unwrap_or(false);
            let valid_salt = !salt.is_empty();
            let valid_hex =
                hex_hash.len() == 64 && hex_hash.bytes().all(|b| b.is_ascii_hexdigit());
            valid_iter && valid_salt && valid_hex
        }
        _ => false,
    }
}

/// Internal testable helper untuk menyimpan hash password admin ke path tertentu (idempoten).
fn save_synced_admin_password_hash_to(
    path: &Path,
    hash: &str,
    apply_system_acl: bool,
) -> Result<bool, String> {
    let trimmed = hash.trim();
    if !is_valid_admin_password_hash(trimmed) {
        return Err("Format admin_password_hash tidak valid (wajib sha256-iter$...)".to_string());
    }

    // Idempoten: jangan tulis ulang jika isi sudah sama
    if let Ok(existing) = fs::read_to_string(path) {
        if existing.trim() == trimmed {
            return Ok(false);
        }
    }

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Gagal membuat folder security cache: {}", e))?;
    }

    fs::write(path, trimmed)
        .map_err(|e| format!("Gagal menulis security cache {:?}: {}", path, e))?;

    if apply_system_acl {
        let path_str = path.to_string_lossy().to_string();
        let out = Command::new("icacls.exe")
            .args([&path_str, "/inheritance:r", "/grant:r", "SYSTEM:(F)"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Gagal menjalankan icacls pada security.dat: {}", e))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            warn!(
                "Peringatan icacls pada {}: {}",
                path_str,
                stderr.trim()
            );
        }
    }

    Ok(true)
}

/// Internal testable helper untuk membaca hash password admin dari path tertentu.
fn load_synced_admin_password_hash_from(path: &Path) -> Option<String> {
    let content = fs::read_to_string(path).ok()?;
    let trimmed = content.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Menyimpan `admin_password_hash` hasil sinkronisasi heartbeat ITMS Pro ke `C:\ProgramData\ITMS\security.dat`
/// dengan ACL terkunci khusus `NT AUTHORITY\SYSTEM` (`SYSTEM:(F)`). Mengembalikan `Ok(true)` jika ada pembaruan.
pub fn save_synced_admin_password_hash(hash: &str) -> Result<bool, String> {
    save_synced_admin_password_hash_to(Path::new(SECURITY_CACHE_PATH), hash, true)
}

/// Membaca `admin_password_hash` dari cache terkunci `C:\ProgramData\ITMS\security.dat`.
pub fn load_synced_admin_password_hash() -> Option<String> {
    load_synced_admin_password_hash_from(Path::new(SECURITY_CACHE_PATH))
}

/// Memverifikasi plaintext password terhadap `admin_password_hash`.
pub fn verify_admin_password(password: &str, stored_hash: &str) -> bool {
    let stored = stored_hash.trim();
    if stored.is_empty() || password.is_empty() {
        return false;
    }

    let parts: Vec<&str> = stored.split('$').collect();
    match parts.as_slice() {
        ["sha256-iter", iter_str, salt, expected_hex] => {
            let Ok(iters) = iter_str.parse::<u32>() else {
                return false;
            };
            if iters == 0 || iters > 5_000_000 {
                return false;
            }
            let actual = compute_iterated_sha256(password, salt, iters);
            constant_time_eq(actual.as_bytes(), expected_hex.to_lowercase().as_bytes())
        }
        ["sha256", salt, expected_hex] => {
            let actual = compute_iterated_sha256(password, salt, 1);
            constant_time_eq(actual.as_bytes(), expected_hex.to_lowercase().as_bytes())
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sddl_locked_vs_unlocked() {
        assert!(parse_sddl_is_locked(SDDL_LOCKED));
        assert!(!parse_sddl_is_locked(SDDL_UNLOCKED));
    }

    #[test]
    fn test_admin_password_hash_and_verify() {
        let hash = hash_admin_password("SuperSecretIT#2026");
        assert!(hash.starts_with("sha256-iter$100000$"));
        assert!(verify_admin_password("SuperSecretIT#2026", &hash));
        assert!(!verify_admin_password("WrongPassword", &hash));
        assert!(!verify_admin_password("", &hash));
        assert!(!verify_admin_password("SuperSecretIT#2026", ""));
    }

    #[test]
    fn test_simple_salted_sha256_compat() {
        let simple_hash = compute_iterated_sha256("Admin123!", "mysalt", 1);
        let stored = format!("sha256$mysalt${}", simple_hash);
        assert!(verify_admin_password("Admin123!", &stored));
        assert!(!verify_admin_password("Admin123", &stored));
    }

    #[test]
    fn test_save_and_load_synced_admin_password_hash_idempotent() {
        let tmp_path = std::env::temp_dir().join(format!(
            "itms_security_cache_test_{}.dat",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp_path);

        assert_eq!(load_synced_admin_password_hash_from(&tmp_path), None);

        // Format tidak valid harus ditolak
        assert!(save_synced_admin_password_hash_to(&tmp_path, "plaintext-bad", false).is_err());
        assert!(!is_valid_admin_password_hash("sha256$salt$short"));

        let valid_hash = hash_admin_password("CentralITMS#2026");
        assert!(is_valid_admin_password_hash(&valid_hash));

        // Penulisan pertama -> Ok(true)
        assert_eq!(
            save_synced_admin_password_hash_to(&tmp_path, &valid_hash, false).unwrap(),
            true
        );
        assert_eq!(
            load_synced_admin_password_hash_from(&tmp_path),
            Some(valid_hash.clone())
        );

        // Penulisan kedua dengan hash identik -> idempoten Ok(false)
        assert_eq!(
            save_synced_admin_password_hash_to(&tmp_path, &valid_hash, false).unwrap(),
            false
        );

        // Verifikasi password terhadap hash yang dimuat dari cache
        let loaded = load_synced_admin_password_hash_from(&tmp_path).unwrap();
        assert!(verify_admin_password("CentralITMS#2026", &loaded));
        assert!(!verify_admin_password("WrongPass", &loaded));

        let _ = fs::remove_file(&tmp_path);
    }
}
