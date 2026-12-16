use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::net::UdpSocket;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use sysinfo::System;
use tracing::{info, warn};

const CREATE_NO_WINDOW: u32 = 0x08000000;
const PERSISTENT_UUID_PATH: &str = r"C:\ProgramData\ITMS\machine_uuid.txt";

/// Daftar SMBIOS/BIOS UUID placeholder generik pabrik yang sering duplikat di banyak motherboard OEM/rakitan.
const GENERIC_SMBIOS_UUIDS: &[&str] = &[
    "03000200-0400-0500-0006-000700080009",
    "00020003-0004-0005-0006-000700080009",
    "00000000-0000-0000-0000-000000000000",
    "ffffffff-ffff-ffff-ffff-ffffffffffff",
    "11111111-1111-1111-1111-111111111111",
    "12345678-1234-1234-1234-1234567890ab",
    "03000200-0400-0500-0006-000700080008",
];

/// Memeriksa apakah string UUID kosong, tidak berformat UUID valid (`8-4-4-4-12` hex),
/// termasuk dalam daftar placeholder SMBIOS generik, atau seluruh karakter hex-nya identik.
pub fn is_generic_or_invalid_uuid(uuid: &str) -> bool {
    let normalized = uuid.trim().to_ascii_lowercase();
    let bytes = normalized.as_bytes();
    if bytes.len() != 36 {
        return true;
    }

    // Validasi format 8-4-4-4-12 dengan karakter hex ASCII
    for (i, &b) in bytes.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if b != b'-' {
                return true;
            }
        } else if !b.is_ascii_hexdigit() {
            return true;
        }
    }

    if GENERIC_SMBIOS_UUIDS.contains(&normalized.as_str()) {
        return true;
    }

    // Tolak UUID dengan seluruh 32 karakter hex identik (misal aaaaaaaa-..., 99999999-...)
    let mut hex_iter = bytes.iter().copied().filter(|&b| b != b'-');
    if let Some(first) = hex_iter.next() {
        if hex_iter.all(|b| b == first) {
            return true;
        }
    }

    false
}

/// Menghasilkan UUID v4 baru berbasis entropi waktu + PID + hostname + counter untuk fallback persisten terakhir.
fn generate_fallback_uuid_v4() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let host = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "UNKNOWN".to_string());

    let mut hasher = Sha256::new();
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(host.as_bytes());
    let mut digest = [0u8; 16];
    let hash = hasher.finalize();
    digest.copy_from_slice(&hash[..16]);

    // RFC 4122 version 4 & variant 10xx
    digest[6] = (digest[6] & 0x0f) | 0x40;
    digest[8] = (digest[8] & 0x3f) | 0x80;

    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3],
        digest[4], digest[5],
        digest[6], digest[7],
        digest[8], digest[9],
        digest[10], digest[11], digest[12], digest[13], digest[14], digest[15]
    )
}

/// Membaca atau membuat UUID persisten pada path file fallback (`C:\ProgramData\ITMS\machine_uuid.txt`).
pub fn load_or_create_persistent_uuid(path: &Path) -> String {
    if let Ok(existing) = fs::read_to_string(path) {
        let trimmed = existing.trim();
        if !is_generic_or_invalid_uuid(trimmed) {
            return trimmed.to_string();
        }
    }

    let generated = generate_fallback_uuid_v4();
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(path, &generated) {
        warn!(
            "Gagal menyimpan persistent fallback UUID ke {:?}: {}",
            path, e
        );
    } else {
        info!(
            "Persistent fallback machine_uuid dibuat dan disimpan ke {:?}: {}",
            path, generated
        );
    }
    generated
}

/// Membaca `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` menggunakan Win32 Registry API
/// dengan flag `KEY_WOW64_64KEY` agar konsisten antara binary 32-bit (`x86`) dan 64-bit (`x86_64`) di OS 64-bit.
pub fn fetch_windows_machine_guid() -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_64KEY, REG_VALUE_TYPE,
    };

    let subkey: Vec<u16> = OsStr::new(r"SOFTWARE\Microsoft\Cryptography")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let value_name: Vec<u16> = OsStr::new("MachineGuid")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let mut hkey = HKEY::default();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            PCWSTR(subkey.as_ptr()),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        )
        .is_err()
        {
            return None;
        }

        let mut buf = [0u16; 128];
        let mut buf_bytes = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let mut val_type = REG_VALUE_TYPE::default();
        let query_res = RegQueryValueExW(
            hkey,
            PCWSTR(value_name.as_ptr()),
            None,
            Some(&mut val_type),
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut buf_bytes),
        );
        let _ = RegCloseKey(hkey);

        if query_res.is_err() || buf_bytes == 0 {
            return None;
        }

        let u16_len = (buf_bytes as usize) / std::mem::size_of::<u16>();
        let slice = &buf[..u16_len.min(buf.len())];
        let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        let guid = String::from_utf16_lossy(&slice[..end]).trim().to_string();
        if guid.is_empty() {
            None
        } else {
            Some(guid)
        }
    }
}

/// Alur deterministik & testable untuk menentukan `machine_uuid`:
/// 1. SMBIOS UUID (jika valid dan bukan generic/placeholder).
/// 2. Fallback ke Windows `MachineGuid` (jika valid dan bukan generic).
/// 3. Fallback ke persistent UUID file (`C:\ProgramData\ITMS\machine_uuid.txt`).
pub fn resolve_machine_uuid(
    smbios_uuid: Option<&str>,
    machine_guid: Option<&str>,
    persistent_path: &Path,
) -> String {
    if let Some(raw) = smbios_uuid {
        let trimmed = raw.trim();
        if !is_generic_or_invalid_uuid(trimmed) {
            return trimmed.to_string();
        }
        warn!(
            "SMBIOS UUID '{}' terdeteksi generic/placeholder atau tidak valid; beralih ke fallback Windows MachineGuid.",
            trimmed
        );
    }

    if let Some(guid) = machine_guid {
        let trimmed = guid.trim();
        if !is_generic_or_invalid_uuid(trimmed) {
            info!(
                "Menggunakan fallback Windows Registry MachineGuid sebagai machine_uuid: {}",
                trimmed
            );
            return trimmed.to_string();
        }
        warn!(
            "Windows MachineGuid '{}' tidak valid/generic; beralih ke persistent fallback UUID.",
            trimmed
        );
    } else {
        warn!("Gagal membaca Windows MachineGuid; beralih ke persistent fallback UUID.");
    }

    load_or_create_persistent_uuid(persistent_path)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemMetrics {
    pub cpu_usage_pct: f32,
    pub memory_used_mb: u64,
    pub uptime_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EndpointIdentity {
    pub machine_uuid: String,
    pub hostname: String,
    pub mac_address: String,
    pub ip_address: String,
}

pub struct HardwareCollector {
    sys: System,
    cached_identity: Option<EndpointIdentity>,
}

impl HardwareCollector {
    pub fn new() -> Self {
        let mut sys = System::new_all();
        sys.refresh_all();
        Self {
            sys,
            cached_identity: None,
        }
    }

    /// Mendapatkan identitas endpoint (Machine UUID, Hostname, MAC, IP)
    pub fn get_identity(&mut self) -> EndpointIdentity {
        if let Some(ref id) = self.cached_identity {
            return id.clone();
        }

        let machine_uuid = Self::fetch_smbios_uuid();
        let hostname = Self::fetch_hostname();
        let ip_address = Self::fetch_local_ip();
        let mac_address = Self::fetch_primary_mac(&ip_address);

        let identity = EndpointIdentity {
            machine_uuid,
            hostname,
            mac_address,
            ip_address,
        };

        self.cached_identity = Some(identity.clone());
        identity
    }

    /// Mengambil metrik performa sistem terkini (CPU, Memori, Uptime)
    pub fn get_metrics(&mut self) -> SystemMetrics {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();

        let cpu_usage_pct = self.sys.global_cpu_info().cpu_usage();
        let memory_used_mb = self.sys.used_memory() / (1024 * 1024);
        let uptime_seconds = System::uptime();

        SystemMetrics {
            cpu_usage_pct,
            memory_used_mb,
            uptime_seconds,
        }
    }

    /// Mengambil UUID unik mesin via SMBIOS / WMI dengan blacklist placeholder generik,
    /// fallback ke HKLM\...\Cryptography\MachineGuid (KEY_WOW64_64KEY), dan fallback file persisten.
    fn fetch_smbios_uuid() -> String {
        let smbios_candidate = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "(Get-CimInstance -ClassName Win32_ComputerSystemProduct).UUID",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()
            .map(|out| String::from_utf8_lossy(&out.stdout).trim().to_string())
            .filter(|s| !s.is_empty());

        let machine_guid = fetch_windows_machine_guid();
        resolve_machine_uuid(
            smbios_candidate.as_deref(),
            machine_guid.as_deref(),
            Path::new(PERSISTENT_UUID_PATH),
        )
    }

    /// Mengambil hostname komputer
    fn fetch_hostname() -> String {
        std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "UNKNOWN-HOST".to_string())
    }

    /// Mengambil Primary MAC Address yang sesuai dengan adapter IP lokal aktif
    fn fetch_primary_mac(target_ip: &str) -> String {
        #[cfg(windows)]
        {
            if let Some(mac) = Self::fetch_windows_mac_for_ip(target_ip) {
                return mac;
            }
        }

        // Fallback jika API Windows tidak menemukan adapter yang cocok
        match mac_address::get_mac_address() {
            Ok(Some(ma)) => ma.to_string().to_uppercase(),
            _ => "00:00:00:00:00:00".to_string(),
        }
    }

    #[cfg(windows)]
    fn fetch_windows_mac_for_ip(target_ip: &str) -> Option<String> {
        use std::net::Ipv4Addr;
        use windows::Win32::NetworkManagement::IpHelper::{
            GetAdaptersAddresses, GET_ADAPTERS_ADDRESSES_FLAGS, IP_ADAPTER_ADDRESSES_LH,
        };
        use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

        let mut buf_len = 15000u32;
        let mut buffer: Vec<u8> = vec![0; buf_len as usize];
        let flags = GET_ADAPTERS_ADDRESSES_FLAGS(0);

        let ret = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut buf_len,
            )
        };

        if ret == 111 { // ERROR_BUFFER_OVERFLOW
            buffer.resize(buf_len as usize, 0);
            let ret2 = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC.0 as u32,
                    flags,
                    None,
                    Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                    &mut buf_len,
                )
            };
            if ret2 != 0 {
                return None;
            }
        } else if ret != 0 {
            return None;
        }

        let mut first_active_physical_mac = None;
        let mut curr_ptr = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;

        while !curr_ptr.is_null() {
            let adapter = unsafe { &*curr_ptr };
            let is_up = adapter.OperStatus.0 == 1; // IfOperStatusUp
            let if_type = adapter.IfType; // 6 = Ethernet, 71 = Wi-Fi (IEEE 802.11)
            let mac_len = adapter.PhysicalAddressLength as usize;

            let mac_str = if mac_len == 6 {
                let p = adapter.PhysicalAddress;
                let s = format!("{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}", p[0], p[1], p[2], p[3], p[4], p[5]);
                if s != "00:00:00:00:00:00" {
                    Some(s)
                } else {
                    None
                }
            } else {
                None
            };

            // Kumpulkan IPv4 dari adapter ini
            let mut matched_target_ip = false;
            let mut u_ptr = adapter.FirstUnicastAddress;
            while !u_ptr.is_null() {
                let u = unsafe { &*u_ptr };
                let sa = unsafe { &*u.Address.lpSockaddr };
                if sa.sa_family == AF_INET {
                    let sin = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_IN) };
                    let ip = Ipv4Addr::from(u32::from_be(unsafe { sin.sin_addr.S_un.S_addr })).to_string();
                    if !target_ip.is_empty() && target_ip != "127.0.0.1" && ip == target_ip {
                        matched_target_ip = true;
                        break;
                    }
                }
                u_ptr = u.Next;
            }

            // Prioritas 1: Adapter yang IP-nya sama persis dengan target_ip (outbound IP)
            if matched_target_ip {
                if let Some(ref m) = mac_str {
                    return Some(m.clone());
                }
            }

            // Simpan kandidat terbaik untuk fallback jika IP matching gagal:
            // Harus adapter Up, tipe Ethernet/Wi-Fi, dan bukan virtual VPN/TAP
            if first_active_physical_mac.is_none() && is_up && (if_type == 6 || if_type == 71) {
                let desc = unsafe { adapter.Description.to_string().unwrap_or_default().to_lowercase() };
                let name = unsafe { adapter.FriendlyName.to_string().unwrap_or_default().to_lowercase() };
                let is_virtual = desc.contains("tap")
                    || desc.contains("vpn")
                    || desc.contains("virtual")
                    || desc.contains("tailscale")
                    || desc.contains("zerotier")
                    || name.contains("vpn")
                    || name.contains("tap");

                if !is_virtual && mac_str.is_some() {
                    first_active_physical_mac = mac_str;
                }
            }

            curr_ptr = adapter.Next;
        }

        first_active_physical_mac
    }

    /// Mengambil Local IP address aktif yang mengarah ke gateway default
    fn fetch_local_ip() -> String {
        // Melakukan bind UDP socket dummy ke rute publik (tidak mengirimkan paket sesungguhnya)
        // untuk mengetahui interface IP lokal yang dipilih OS
        if let Ok(socket) = UdpSocket::bind("0.0.0.0:0") {
            if socket.connect("8.8.8.8:80").is_ok() {
                if let Ok(local_addr) = socket.local_addr() {
                    return local_addr.ip().to_string();
                }
            }
        }
        "127.0.0.1".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_get_identity() {
        let mut collector = HardwareCollector::new();
        let identity = collector.get_identity();
        assert!(!identity.hostname.is_empty());
        assert!(!identity.ip_address.is_empty());
        assert_eq!(identity.mac_address.len(), 17);
        assert_ne!(identity.mac_address, "00:00:00:00:00:00");
        assert!(!is_generic_or_invalid_uuid(&identity.machine_uuid));
    }

    #[test]
    fn test_is_generic_or_invalid_uuid() {
        // Placeholder pabrik terkenal & variasi case/whitespace -> wajib ditolak (true)
        let bad_uuids = [
            "",
            "   ",
            "not-a-uuid",
            "03000200-0400-0500-0006-000700080009",
            "  03000200-0400-0500-0006-000700080009  ",
            "03000200-0400-0500-0006-000700080008",
            "00020003-0004-0005-0006-000700080009",
            "00000000-0000-0000-0000-000000000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            "11111111-1111-1111-1111-111111111111",
            "12345678-1234-1234-1234-1234567890AB",
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "99999999-9999-9999-9999-999999999999",
            "GGGGGGGG-1234-1234-1234-1234567890AB",
        ];
        for bad in bad_uuids {
            assert!(
                is_generic_or_invalid_uuid(bad),
                "UUID '{}' seharusnya terdeteksi generic/invalid",
                bad
            );
        }

        // UUID unik normal -> wajib lolos (false)
        let good_uuids = [
            "4C4C4544-004B-4D10-8043-B2C04F323533",
            "9f3b1c20-7e44-4d8a-9b12-3f7a81c456de",
            "  d8a1f2c3-5b6e-47a8-9c01-23456789abcd  ",
        ];
        for good in good_uuids {
            assert!(
                !is_generic_or_invalid_uuid(good),
                "UUID valid '{}' tidak boleh dianggap generic",
                good
            );
        }
    }

    #[test]
    fn test_resolve_machine_uuid_fallback_chain() {
        let tmp_file = std::env::temp_dir().join("itms_test_persistent_machine_uuid.txt");
        let _ = fs::remove_file(&tmp_file);

        // 1. SMBIOS valid & unik -> tetap dipakai apa adanya (backward-compatible)
        let normal = resolve_machine_uuid(
            Some("4C4C4544-004B-4D10-8043-B2C04F323533"),
            Some("9f3b1c20-7e44-4d8a-9b12-3f7a81c456de"),
            &tmp_file,
        );
        assert_eq!(normal, "4C4C4544-004B-4D10-8043-B2C04F323533");

        // 2. SMBIOS generic OEM -> fallback ke Windows MachineGuid
        let fallback_guid = resolve_machine_uuid(
            Some("03000200-0400-0500-0006-000700080009"),
            Some("9f3b1c20-7e44-4d8a-9b12-3f7a81c456de"),
            &tmp_file,
        );
        assert_eq!(fallback_guid, "9f3b1c20-7e44-4d8a-9b12-3f7a81c456de");

        // 3. SMBIOS & MachineGuid gagal/invalid -> buat & baca ulang persistent UUID file
        let created = resolve_machine_uuid(
            Some("03000200-0400-0500-0006-000700080009"),
            None,
            &tmp_file,
        );
        assert!(!is_generic_or_invalid_uuid(&created));
        let reloaded = resolve_machine_uuid(None, Some("00000000-0000-0000-0000-000000000000"), &tmp_file);
        assert_eq!(created, reloaded);

        let _ = fs::remove_file(&tmp_file);
    }

    #[test]
    fn test_fetch_windows_machine_guid_reads_valid_guid() {
        let guid = fetch_windows_machine_guid().expect("Windows MachineGuid harus terbaca via KEY_WOW64_64KEY");
        assert!(!is_generic_or_invalid_uuid(&guid));
    }
}
