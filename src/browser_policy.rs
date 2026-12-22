use crate::config::PolicyConfig;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::ERROR_NO_MORE_ITEMS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegDeleteValueW, RegEnumKeyExW, RegOpenKeyExW,
    RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_WRITE, REG_DWORD,
    REG_OPTION_NON_VOLATILE, REG_SZ,
};

pub const MIN_TEMP_UNLOCK_MINS: u64 = 5;
pub const MAX_TEMP_UNLOCK_MINS: u64 = 120;

#[derive(Debug, Default)]
struct UserLockdownState {
    configured_enabled: bool,
    blocked_portable_exes: Vec<String>,
    lockdown_active: bool,
    temp_unlock_until: Option<Instant>,
    generation: u64,
}

static LOCKDOWN_STATE: OnceLock<Mutex<UserLockdownState>> = OnceLock::new();

fn lockdown_state() -> &'static Mutex<UserLockdownState> {
    LOCKDOWN_STATE.get_or_init(|| Mutex::new(UserLockdownState::default()))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Menulis nilai REG_SZ ke `<root>\<subkey>\<value_name>`
fn set_reg_string(root: HKEY, subkey: &str, value_name: &str, data: &str) -> Result<(), String> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let data_w = to_wide_null(data);
        let mut hkey = HKEY::default();

        let create_err = RegCreateKeyExW(
            root,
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

        let byte_slice = std::slice::from_raw_parts(
            data_w.as_ptr() as *const u8,
            data_w.len() * std::mem::size_of::<u16>(),
        );
        let set_err = RegSetValueExW(
            hkey,
            PCWSTR(value_w.as_ptr()),
            0,
            REG_SZ,
            Some(byte_slice),
        );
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

/// Menulis nilai REG_DWORD ke `<root>\<subkey>\<value_name>`
fn set_reg_dword(root: HKEY, subkey: &str, value_name: &str, data: u32) -> Result<(), String> {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey = HKEY::default();

        let create_err = RegCreateKeyExW(
            root,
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

/// Menghapus value registry `<root>\<subkey>\<value_name>` secara best-effort (tidak error jika belum ada).
fn delete_reg_value(root: HKEY, subkey: &str, value_name: &str) {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let value_w = to_wide_null(value_name);
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(root, PCWSTR(subkey_w.as_ptr()), 0, KEY_WRITE, &mut hkey).is_ok() {
            let _ = RegDeleteValueW(hkey, PCWSTR(value_w.as_ptr()));
            let _ = RegCloseKey(hkey);
        }
    }
}

/// Menghapus subkey beserta seluruh isinya secara best-effort.
fn delete_reg_tree(root: HKEY, subkey: &str) {
    unsafe {
        let subkey_w = to_wide_null(subkey);
        let _ = RegDeleteTreeW(root, PCWSTR(subkey_w.as_ptr()));
    }
}

fn set_hklm_string(subkey: &str, value_name: &str, data: &str) -> Result<(), String> {
    set_reg_string(HKEY_LOCAL_MACHINE, subkey, value_name, data)
}

fn set_hklm_dword(subkey: &str, value_name: &str, data: u32) -> Result<(), String> {
    set_reg_dword(HKEY_LOCAL_MACHINE, subkey, value_name, data)
}

/// Menerapkan (atau membersihkan secara simetris / Auto-Revert) kebijakan Enterprise Browser Policy pada Windows Registry (HKLM):
/// - Jika `enforce_browser_policy = false`, seluruh value HKLM untuk Chrome, Edge, dan Firefox yang pernah ditulis daemon akan dihapus.
/// - Jika `enforce_browser_policy = true`, setiap sub-kebijakan granular diterapkan secara simetris:
///   - `block_incognito`: Chrome `IncognitoModeAvailability=1`, Edge `InPrivateModeAvailability=1`, Firefox `DisablePrivateBrowsing=1`
///   - `block_guest_mode`: Chrome/Edge `BrowserGuestModeEnabled=0`
///   - `block_delete_history`: Chrome/Edge `AllowDeletingBrowserHistory=0`
///   - `block_dns_over_https`: Chrome/Edge `DnsOverHttpsMode="off"`, Firefox `DNSOverHTTPS\Enabled=0`
///   - `block_browser_extensions`: Chrome/Edge `ExtensionInstallBlocklist\1="*"`, Firefox `ExtensionSettings=blocked` + `BlockAboutAddons=1`
///   - Firefox `BlockAboutConfig=1` aktif selama `enforce_browser_policy = true`.
pub fn enforce_enterprise_browser_policies(policy_cfg: &PolicyConfig) {
    let chrome_key = r"SOFTWARE\Policies\Google\Chrome";
    let chrome_ext_blocklist = r"SOFTWARE\Policies\Google\Chrome\ExtensionInstallBlocklist";
    let edge_key = r"SOFTWARE\Policies\Microsoft\Edge";
    let edge_ext_blocklist = r"SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallBlocklist";
    let firefox_key = r"SOFTWARE\Policies\Mozilla\Firefox";
    let firefox_doh_key = r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS";

    if !policy_cfg.enforce_browser_policy {
        // Master switch nonaktif -> Auto-Revert seluruh Registry value HKLM milik Chrome, Edge & Firefox
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "DnsOverHttpsMode");
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "IncognitoModeAvailability");
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "BrowserGuestModeEnabled");
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "AllowDeletingBrowserHistory");
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_ext_blocklist, "1");

        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "DnsOverHttpsMode");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "InPrivateModeAvailability");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "BrowserGuestModeEnabled");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "AllowDeletingBrowserHistory");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_ext_blocklist, "1");

        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "DisablePrivateBrowsing");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "BlockAboutAddons");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "BlockAboutConfig");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "ExtensionSettings");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_doh_key, "Enabled");

        info!(
            "Enterprise Browser Policy nonaktif (enforce_browser_policy = false); seluruh Registry policy HKLM untuk Chrome, Edge & Firefox telah dibersihkan."
        );
        return;
    }

    let mut ops: Vec<(&str, Result<(), String>)> = Vec::new();

    // 1. Incognito / InPrivate / Private Browsing
    if policy_cfg.block_incognito {
        ops.push((
            "Chrome IncognitoModeAvailability=1",
            set_hklm_dword(chrome_key, "IncognitoModeAvailability", 1),
        ));
        ops.push((
            "Edge InPrivateModeAvailability=1",
            set_hklm_dword(edge_key, "InPrivateModeAvailability", 1),
        ));
        ops.push((
            "Firefox DisablePrivateBrowsing=1",
            set_hklm_dword(firefox_key, "DisablePrivateBrowsing", 1),
        ));
    } else {
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "IncognitoModeAvailability");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "InPrivateModeAvailability");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "DisablePrivateBrowsing");
    }

    // 2. Guest Mode (Chrome & Edge)
    if policy_cfg.block_guest_mode {
        ops.push((
            "Chrome BrowserGuestModeEnabled=0",
            set_hklm_dword(chrome_key, "BrowserGuestModeEnabled", 0),
        ));
        ops.push((
            "Edge BrowserGuestModeEnabled=0",
            set_hklm_dword(edge_key, "BrowserGuestModeEnabled", 0),
        ));
    } else {
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "BrowserGuestModeEnabled");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "BrowserGuestModeEnabled");
    }

    // 3. Delete Browser History (Chrome & Edge)
    if policy_cfg.block_delete_history {
        ops.push((
            "Chrome AllowDeletingBrowserHistory=0",
            set_hklm_dword(chrome_key, "AllowDeletingBrowserHistory", 0),
        ));
        ops.push((
            "Edge AllowDeletingBrowserHistory=0",
            set_hklm_dword(edge_key, "AllowDeletingBrowserHistory", 0),
        ));
    } else {
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "AllowDeletingBrowserHistory");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "AllowDeletingBrowserHistory");
    }

    // 4. DNS-over-HTTPS (Chrome, Edge & Firefox)
    if policy_cfg.block_dns_over_https {
        ops.push((
            "Chrome DnsOverHttpsMode=off",
            set_hklm_string(chrome_key, "DnsOverHttpsMode", "off"),
        ));
        ops.push((
            "Edge DnsOverHttpsMode=off",
            set_hklm_string(edge_key, "DnsOverHttpsMode", "off"),
        ));
        ops.push((
            "Firefox DNSOverHTTPS\\Enabled=0",
            set_hklm_dword(firefox_doh_key, "Enabled", 0),
        ));
    } else {
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_key, "DnsOverHttpsMode");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_key, "DnsOverHttpsMode");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_doh_key, "Enabled");
    }

    // 5. Browser Extensions (Chrome, Edge & Firefox)
    if policy_cfg.block_browser_extensions {
        ops.push((
            "Chrome ExtensionInstallBlocklist\\1=*",
            set_hklm_string(chrome_ext_blocklist, "1", "*"),
        ));
        ops.push((
            "Edge ExtensionInstallBlocklist\\1=*",
            set_hklm_string(edge_ext_blocklist, "1", "*"),
        ));
        ops.push((
            "Firefox ExtensionSettings=blocked",
            set_hklm_string(
                firefox_key,
                "ExtensionSettings",
                r#"{"*":{"installation_mode":"blocked"}}"#,
            ),
        ));
        ops.push((
            "Firefox BlockAboutAddons=1",
            set_hklm_dword(firefox_key, "BlockAboutAddons", 1),
        ));
    } else {
        delete_reg_value(HKEY_LOCAL_MACHINE, chrome_ext_blocklist, "1");
        delete_reg_value(HKEY_LOCAL_MACHINE, edge_ext_blocklist, "1");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "ExtensionSettings");
        delete_reg_value(HKEY_LOCAL_MACHINE, firefox_key, "BlockAboutAddons");
    }

    // 6. Firefox about:config tetap diblokir selama master switch enforce_browser_policy aktif
    ops.push((
        "Firefox BlockAboutConfig=1",
        set_hklm_dword(firefox_key, "BlockAboutConfig", 1),
    ));

    let mut applied = 0usize;
    let mut failed = 0usize;

    for (label, res) in ops {
        match res {
            Ok(_) => applied += 1,
            Err(e) => {
                failed += 1;
                warn!(
                    "Browser policy [{}] gagal diterapkan (butuh LocalSystem/Administrator): {}",
                    label, e
                );
            }
        }
    }

    if applied > 0 && failed == 0 {
        info!(
            "Enterprise Browser Policy aktif ({} kebijakan HKLM diterapkan; incognito={}, guest={}, history={}, doh={}, extensions={}).",
            applied,
            policy_cfg.block_incognito,
            policy_cfg.block_guest_mode,
            policy_cfg.block_delete_history,
            policy_cfg.block_dns_over_https,
            policy_cfg.block_browser_extensions
        );
    } else if applied > 0 {
        warn!(
            "Enterprise Browser Policy diterapkan sebagian: {} berhasil, {} gagal.",
            applied, failed
        );
    }
}

/// Menentukan apakah nama subkey `HKEY_USERS` adalah SID akun user interaktif (non-SYSTEM, non-Classes).
/// Akun LocalSystem (`S-1-5-18`), LocalService (`S-1-5-19`), NetworkService (`S-1-5-20`), `.DEFAULT`,
/// dan hive `*_Classes` SELALU dikecualikan agar daemon `LocalSystem` tidak pernah terblokir.
pub fn is_interactive_user_sid(sid: &str) -> bool {
    let trimmed = sid.trim();
    let upper = trimmed.to_ascii_uppercase();
    upper.starts_with("S-1-5-21-") && !upper.ends_with("_CLASSES")
}

/// Mengambil daftar SID user interaktif yang hive-nya sedang termuat di `HKEY_USERS`.
pub fn enumerate_interactive_user_sids() -> Vec<String> {
    let mut sids = Vec::new();
    let mut index: u32 = 0;

    unsafe {
        loop {
            let mut name_buf = [0u16; 256];
            let mut name_len = name_buf.len() as u32;
            let err = RegEnumKeyExW(
                HKEY_USERS,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                None,
            );
            if err == ERROR_NO_MORE_ITEMS {
                break;
            }
            if err.is_err() {
                debug!("RegEnumKeyExW(HKEY_USERS, {}) error: {:?}", index, err);
                break;
            }
            let sid = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if is_interactive_user_sid(&sid) {
                sids.push(sid);
            }
            index = index.saturating_add(1);
        }
    }

    sids
}

/// Menerapkan OS & Portable App Lockdown pada satu hive user interaktif `HKU\<SID>`.
/// Catatan penting: `DisableCMD = 2` (BUKAN `1`) agar script `.bat` sistem tetap dapat berjalan.
fn apply_user_lockdown_for_sid(sid: &str, blocked_exes: &[String]) -> Result<(), String> {
    let sys_policy = format!(r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\System", sid);
    let cmd_policy = format!(r"{}\Software\Policies\Microsoft\Windows\System", sid);
    let exp_policy = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        sid
    );
    let disallow_subkey = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun",
        sid
    );

    set_reg_dword(HKEY_USERS, &sys_policy, "DisableRegistryTools", 1)?;
    // WAJIB nilai 2 (bukan 1) agar script .bat sistem tetap dapat berjalan!
    set_reg_dword(HKEY_USERS, &cmd_policy, "DisableCMD", 2)?;
    set_reg_dword(HKEY_USERS, &exp_policy, "DisallowRun", 1)?;

    // Reset daftar DisallowRun sebelumnya agar selalu sinkron dengan config
    delete_reg_tree(HKEY_USERS, &disallow_subkey);
    let mut idx = 1usize;
    for exe in blocked_exes {
        let trimmed = exe.trim();
        if trimmed.is_empty() {
            continue;
        }
        set_reg_string(HKEY_USERS, &disallow_subkey, &idx.to_string(), trimmed)?;
        idx += 1;
    }

    Ok(())
}

/// Menghapus/menonaktifkan key lockdown sementara pada satu hive user interaktif `HKU\<SID>`.
fn clear_user_lockdown_for_sid(sid: &str) {
    let sys_policy = format!(r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\System", sid);
    let cmd_policy = format!(r"{}\Software\Policies\Microsoft\Windows\System", sid);
    let exp_policy = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        sid
    );
    let disallow_subkey = format!(
        r"{}\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\DisallowRun",
        sid
    );

    delete_reg_value(HKEY_USERS, &sys_policy, "DisableRegistryTools");
    delete_reg_value(HKEY_USERS, &cmd_policy, "DisableCMD");
    delete_reg_value(HKEY_USERS, &exp_policy, "DisallowRun");
    delete_reg_tree(HKEY_USERS, &disallow_subkey);
}

/// Inisialisasi state lockdown per-user dari `PolicyConfig` saat daemon startup.
/// Jika `policy_cfg.enforce_user_lockdown = true`, langsung terapkan ke semua user interaktif aktif.
pub fn init_user_lockdown(policy_cfg: &PolicyConfig) {
    {
        let mut st = lockdown_state().lock().unwrap();
        st.configured_enabled = policy_cfg.enforce_user_lockdown;
        st.blocked_portable_exes = policy_cfg.blocked_portable_exes.clone();
        st.temp_unlock_until = None;
        st.lockdown_active = policy_cfg.enforce_user_lockdown;
    }

    if policy_cfg.enforce_user_lockdown {
        apply_lockdown_to_all_interactive_users(&policy_cfg.blocked_portable_exes);
    } else {
        let sids = enumerate_interactive_user_sids();
        for sid in &sids {
            clear_user_lockdown_for_sid(sid);
        }
        info!(
            "Per-User OS/Portable Lockdown nonaktif (enforce_user_lockdown = false); HKU lockdown dibersihkan pada {} user interaktif.",
            sids.len()
        );
    }
}

fn apply_lockdown_to_all_interactive_users(blocked_exes: &[String]) {
    let sids = enumerate_interactive_user_sids();
    if sids.is_empty() {
        debug!("Per-User Lockdown: belum ada hive user interaktif yang termuat di HKEY_USERS.");
        return;
    }

    let mut applied = 0usize;
    let mut failed = 0usize;
    for sid in &sids {
        match apply_user_lockdown_for_sid(sid, blocked_exes) {
            Ok(()) => applied += 1,
            Err(e) => {
                failed += 1;
                warn!("Gagal menerapkan Per-User Lockdown untuk SID {}: {}", sid, e);
            }
        }
    }

    if applied > 0 && failed == 0 {
        info!(
            "Per-User OS/Portable Lockdown aktif pada {} user interaktif (DisableRegistryTools=1, DisableCMD=2, DisallowRun={} apps).",
            applied,
            blocked_exes.len()
        );
    } else if applied > 0 {
        warn!(
            "Per-User OS/Portable Lockdown diterapkan sebagian: {} berhasil, {} gagal.",
            applied, failed
        );
    }
}

/// Dipanggil secara berkala (misal tiap 60s) untuk memastikan user yang baru login setelah boot
/// juga mendapatkan kebijakan lockdown apabila sedang aktif dan tidak sedang dalam temporary unlock.
pub fn sync_user_lockdown_if_active() {
    let (should_apply, blocked_exes) = {
        let mut st = lockdown_state().lock().unwrap();
        if let Some(until) = st.temp_unlock_until {
            if Instant::now() >= until {
                st.temp_unlock_until = None;
                st.lockdown_active = st.configured_enabled;
            } else {
                return;
            }
        }
        (st.lockdown_active, st.blocked_portable_exes.clone())
    };

    if should_apply {
        apply_lockdown_to_all_interactive_users(&blocked_exes);
    }
}

/// Membatasi durasi temporary unlock ke rentang aman `5..=120` menit.
pub fn clamp_temp_unlock_mins(duration_mins: u64) -> u64 {
    duration_mins.clamp(MIN_TEMP_UNLOCK_MINS, MAX_TEMP_UNLOCK_MINS)
}

/// Membuka sementara kunci OS/Portable tools pada semua `HKU\<SID>` interaktif dan
/// menjadwalkan timer background **Auto Re-Lock** otomatis saat waktu habis.
/// Mengembalikan `remaining_secs` (detik).
pub fn temporarily_unlock_user_tools(duration_mins: u64) -> u64 {
    let clamped_mins = clamp_temp_unlock_mins(duration_mins);
    let duration_secs = clamped_mins * 60;

    let generation = {
        let mut st = lockdown_state().lock().unwrap();
        st.generation = st.generation.wrapping_add(1);
        st.lockdown_active = false;
        st.temp_unlock_until = Some(Instant::now() + Duration::from_secs(duration_secs));
        st.generation
    };

    let sids = enumerate_interactive_user_sids();
    for sid in &sids {
        clear_user_lockdown_for_sid(sid);
    }
    info!(
        "IT Temporary Unlock aktif selama {} menit ({} detik) pada {} user interaktif. Auto Re-Lock dijadwalkan.",
        clamped_mins,
        duration_secs,
        sids.len()
    );

    // Spawn timer background Auto Re-Lock (ringan, hanya 1 timer per generation)
    let wait_dur = Duration::from_secs(duration_secs);
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(wait_dur).await;
            auto_relock_if_generation_matches(generation);
        });
    } else {
        let _ = std::thread::Builder::new()
            .name("itms-auto-relock".to_string())
            .spawn(move || {
                std::thread::sleep(wait_dur);
                auto_relock_if_generation_matches(generation);
            });
    }

    duration_secs
}

fn auto_relock_if_generation_matches(expected_gen: u64) {
    let should_relock = {
        let st = lockdown_state().lock().unwrap();
        st.generation == expected_gen && st.temp_unlock_until.is_some()
    };
    if should_relock {
        info!("Waktu IT Temporary Unlock habis — menjalankan Auto Re-Lock secara otomatis...");
        relock_user_tools_now();
    }
}

/// Mengunci kembali user tools secara instan (tanpa menunggu timer Temporary Unlock habis).
/// Mengembalikan `true` jika lockdown aktif pasca pemanggilan.
pub fn relock_user_tools_now() -> bool {
    let (should_apply, blocked_exes) = {
        let mut st = lockdown_state().lock().unwrap();
        st.generation = st.generation.wrapping_add(1);
        st.temp_unlock_until = None;
        st.lockdown_active = st.configured_enabled;
        (st.configured_enabled, st.blocked_portable_exes.clone())
    };

    if should_apply {
        apply_lockdown_to_all_interactive_users(&blocked_exes);
        info!("User OS/Portable Lockdown dikunci kembali secara instan (relock_user_tools_now).");
        true
    } else {
        info!("relock_user_tools_now dipanggil; enforce_user_lockdown=false sehingga lockdown tetap nonaktif.");
        false
    }
}

/// Mengembalikan `(lockdown_active, temp_unlock_remaining_secs)`.
pub fn get_lockdown_status() -> (bool, u64) {
    let mut st = lockdown_state().lock().unwrap();
    if let Some(until) = st.temp_unlock_until {
        let now = Instant::now();
        if now < until {
            let rem = (until - now).as_secs().max(1);
            return (false, rem);
        }
        st.temp_unlock_until = None;
        st.lockdown_active = st.configured_enabled;
    }
    (st.lockdown_active, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_interactive_user_sid_excludes_system_and_classes() {
        // Wajib diterima: user interaktif lokal & domain
        assert!(is_interactive_user_sid(
            "S-1-5-21-3623811015-3361044348-30300820-1001"
        ));
        assert!(is_interactive_user_sid(
            "S-1-5-21-123456789-987654321-111111111-500"
        ));

        // Wajib ditolak: SYSTEM, LocalService, NetworkService, .DEFAULT, dan *_Classes
        assert!(!is_interactive_user_sid(".DEFAULT"));
        assert!(!is_interactive_user_sid("S-1-5-18"));
        assert!(!is_interactive_user_sid("S-1-5-19"));
        assert!(!is_interactive_user_sid("S-1-5-20"));
        assert!(!is_interactive_user_sid(
            "S-1-5-21-3623811015-3361044348-30300820-1001_Classes"
        ));
        assert!(!is_interactive_user_sid(
            "s-1-5-21-3623811015-3361044348-30300820-1001_classes"
        ));
    }

    #[test]
    fn test_clamp_temp_unlock_mins() {
        assert_eq!(clamp_temp_unlock_mins(0), 5);
        assert_eq!(clamp_temp_unlock_mins(1), 5);
        assert_eq!(clamp_temp_unlock_mins(5), 5);
        assert_eq!(clamp_temp_unlock_mins(30), 30);
        assert_eq!(clamp_temp_unlock_mins(120), 120);
        assert_eq!(clamp_temp_unlock_mins(999), 120);
    }
}
