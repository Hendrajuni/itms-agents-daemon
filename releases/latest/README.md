# ITMS Endpoint Agent Daemon (Windows)

[![Rust Version](https://img.shields.io/badge/rust-2021%20edition-orange.svg)](https://www.rust-lang.org/)
[![Target Platform](https://img.shields.io/badge/platform-Windows%20x64%20%7C%20x86-blue.svg)](https://microsoft.com/windows)
[![Release Version](https://img.shields.io/badge/release-v0.9.1-brightgreen.svg)](releases/v0.9.1/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**ITMS Endpoint Agent Daemon** adalah background service Windows mandiri (*standalone single executable*) berbasis **Rust** yang dirancang untuk mengumpulkan telemetri aktivitas aplikasi, riwayat kunjungan situs web asli (*Real Web History*), volume trafik data jaringan riil, pengawasan Windows Event Log keamanan & crash sistem, spesifikasi perangkat keras, audit inventaris software, orkestrasi **Remote Support (RustDesk)** (discovery, auto-config, hingga *controlled silent install*), serta **Enterprise Tamper Protection (Anti-Stop, SDDL Lock, Watchdog Self-Healing & Admin Control GUI)** secara 100% presisi (*ground truth*), dan mendukung **OTA Auto-Update** otomatis via HTTPS port 443 ke server pusat **ITMS-Pro** (Django).

---

## 🌟 Fitur Utama

* **🩹 Patch Management Engine (Native WUA + Sinergi WUMT & Zero Forced Reboot) (v0.9.0 – v0.9.1):**
  * **Native Windows Update Agent (`src/patch_scanner.rs`):** Menggunakan COM bawaan Windows (`Microsoft.Update.Session` & `Microsoft.Update.SystemInfo`) **tanpa modul PowerShell pihak ketiga** untuk memindai pending updates (`IsInstalled=0 and IsHidden=0`, dengan opsi `include_drivers`), riwayat terinstal (`QueryHistory` `ResultCode == 2` + fallback `Get-HotFix`), serta status `reboot_required`.
  * **Kontrak Two-Way JSON (`patch_command` ↔ `patch_inventory`):** Mendukung perintah jarak jauh `SCAN_PATCHES` dan instalasi selektif `INSTALL_PATCHES` (`update_uids`) di background task non-blocking dengan guard anti-concurrent, lalu langsung mengirim hasil `patch_inventory` ke `POST /network/api/telemetry/push/`.
  * **Sinergi Mode WUMT, Guardrail `full_block` & Zero Forced Reboot (diperkuat di v0.9.1):** Menolak aman `INSTALL_PATCHES` saat perangkat berada dalam mode `full_block` (`"Blocked: device is in Full Block freeze mode"`); membuka sementara `wuauserv`, `BITS`, dan `UsoSvc` ke `Manual` (`demand` via `sc.exe` + fallback PowerShell `Set-Service`/`Start-Service`) dengan polling kesiapan `wuauserv` hingga `RUNNING` (maks 10 detik) sebelum WUA dipanggil, lalu **wajib re-lock** via RAII Drop Guard setelah selesai (sukses/gagal); dan memasang update terpilih dengan `IsForced = false` tanpa pernah memaksa reboot endpoint.
* **🔄 Windows Update Control (WUMT/Sledgehammer) & Offline Policy Persistence (v0.8.0):**
  * Memperluas `[policy]` dengan 2 kontrol baru yang 100% *backward-compatible*: `windows_update_mode` (`"default"` | `"managed_manual"` | `"full_block"`) dan `block_driver_updates` (`false`/`true`).
  * **Adopsi Sledgehammer / WUMT Mode + Auto-Revert Simetris (`src/windows_update_policy.rs`):** Mengelola Registry `WindowsUpdate` & `WindowsUpdate\AU` (`NoAutoUpdate`, `AUOptions`, `NoAutoRebootWithLoggedOnUsers`, `ExcludeWUDriversInQualityUpdate`), start type service `wuauserv` & `UsoSvc`, serta Scheduled Task `UpdateOrchestrator` secara idempoten saat startup maupun secara live tanpa restart.
  * **Offline Policy Persistence (Atomic Write-Back):** Saat menerima `policy_config` baru dari server ITMS-Pro, daemon menerapkan kebijakan secara live sekaligus menyimpan section `[policy]` secara atomik ke `agent.toml` (`toml_edit` + temp file → rename) dengan preservasi 100% section lain agar kebijakan tetap bertahan saat PC reboot tanpa internet. Mode `local` (`policy_config: null`) tidak menimpa `agent.toml`.
* **🛡️ Granular Browser Policy, Auto-Revert Registry & Live Policy Sync (v0.7.4):**
  * Memperluas `[policy]` di `agent.toml` dengan 4 kontrol granular yang 100% *backward-compatible* (default `true`): `block_incognito`, `block_guest_mode`, `block_delete_history`, dan `block_dns_over_https` (sinkron dengan **Tab 4: Policy** di `itms-agent-control v1.2.0`).
  * **Auto-Revert Registry Simetris:** Saat `enforce_browser_policy = false`, daemon otomatis membersihkan seluruh Registry value HKLM milik Chrome, Edge, dan Firefox; saat tiap sub-rule diset `false`, hanya value terkait yang dihapus. Demikian pula saat `enforce_user_lockdown = false`, `init_user_lockdown()` otomatis memanggil `clear_user_lockdown_for_sid()` untuk seluruh SID user interaktif.
  * **Two-Way Live Policy Sync (`ServerPushResponse.policy_config`):** Mendukung penerapan langsung `policy_config` yang dikirim server ITMS-Pro (Fase 7 IPAM) tanpa perlu restart service.
* **📝 Rolling File Logging Real-Time (`C:\ProgramData\ITMS\logs\itms-agent.log`) (v0.7.3):**
  * Menulis log real-time bebas kode ANSI (`with_ansi(false)`, langsung `flush()` per baris) ke `C:\ProgramData\ITMS\logs\itms-agent.log` untuk mendukung tab **Log & Diagnostik** di `Nafistack Agent Control`.
  * Rotasi otomatis berdasarkan ukuran (maks **5 MB**) maupun pergantian hari ke `itms-agent-YYYYMMDD-HHMMSS.log`, dengan pruning otomatis untuk arsip > **5 hari** / > **5 file**.
  * Menghormati `[logging] level` dari `agent.toml` (`trace`/`debug`/`info`/`warn`/`error`), menulis ke file log saat mode `--service` dan ke `stdout` + file log saat mode interaktif `run`.
* **🔑 Fix Sinkronisasi Unattended Password RustDesk (`RustDesk.toml` Real-State Check) (v0.7.2):**
  * Memeriksa kondisi riil `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml` sebelum melewati sinkronisasi password — jika `password = ''` atau key `password` belum ada, daemon memaksa eksekusi `rustdesk.exe --password <pw>` meski cache hash lokal sudah cocok, lalu memverifikasi ulang hasil penulisan.
  * Setelah `INSTALL_RUSTDESK` selesai, daemon menunggu service `RustDesk` berstatus `Running` dan `RustDesk.toml` siap (hingga 20 detik), membersihkan cache hash lama, lalu langsung menerapkan `unattended_password` secara otomatis.
  * Deserialisasi `RustDeskServerConfig` aman terhadap field `null` dan seluruh log sinkronisasi bebas plaintext password.
* **🆔 Blacklist Generic SMBIOS UUID & Hardening Download `INSTALL_RUSTDESK` (v0.7.1):**
  * Mencegah bentrok perangkat OEM/rakitan dengan SMBIOS UUID placeholder pabrik (`03000200-0400-0500-0006-000700080009`, all-zero, all-F, repeated-hex, dll.): otomatis fallback ke `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` (dibaca dengan `KEY_WOW64_64KEY` agar konsisten 32-bit/64-bit) dan fallback persisten ke `C:\ProgramData\ITMS\machine_uuid.txt` — sambil mempertahankan SMBIOS UUID perangkat normal apa adanya.
  * Validasi ketat `INSTALL_RUSTDESK`: menyertakan `?arch=<agent_arch>` + header `X-Agent-Arch`, menolak `Content-Type` HTML/XHTML, memverifikasi magic bytes PE **`MZ`** (`0x4D 0x5A`) & header `X-ITMS-SHA256`, serta mencatat log diagnostik terstruktur.
* **🧩 Multi-Arch (`x64` & `x86`), Dual Named Pipe `ITMSAgentUser`, OS/Portable Lockdown & Quick Fix (v0.7.0):**
  * **Multi-Arch Support (`x86_64` & `x86` Windows 10 32-bit):** Kompilasi dual target (`x86_64-pc-windows-gnu` & `i686-pc-windows-gnu`), pengiriman header `X-Agent-Arch` pada OTA Updater (`latest-release` & download binary) serta RustDesk Installer dengan verifikasi ketat `X-ITMS-SHA256`, dan ekspos field `agent_arch` pada status `\\.\pipe\ITMSAgentControl`.
  * **Upgrade Browser Policy (Chrome, Edge & Firefox):** Menambahkan `BrowserGuestModeEnabled=0`, `AllowDeletingBrowserHistory=0`, `ExtensionInstallBlocklist` (`"1"="*"`) untuk Chrome & Edge, serta kebijakan penuh Mozilla Firefox (`DisablePrivateBrowsing=1`, `BlockAboutAddons=1`, `BlockAboutConfig=1`, `DNSOverHTTPS\Enabled=0`, `ExtensionSettings` blocked) yang dikontrol flag `[policy] block_browser_extensions`.
  * **Per-User OS & Portable App Lockdown (`HKEY_USERS\<SID>`):** Diterapkan aman hanya pada SID user interaktif non-SYSTEM (`enforce_user_lockdown`, default `false`) — `DisableRegistryTools=1`, `DisableCMD=2` (script `.bat` sistem tetap berjalan), `DisallowRun=1` (`blocked_portable_exes`), lengkap dengan **IT Temporary Unlock** (5–120 menit + **Auto Re-Lock** otomatis) dan `relock_tools` instan.
  * **Dual Named Pipe `\\.\pipe\ITMSAgentUser` (`src/user_ipc.rs`):** Pipe terpisah khusus `itms-agent-tray.exe` dengan DACL `Authenticated Users (S-1-5-11)`, *Zero Secret Leak*, dan whitelist ketat 5 aksi: `get_public_info`, `submit_call_it` (dengan metadata terverifikasi ke `POST /network/api/agent/call-it/`), `run_quick_fix` (`restart_spooler` & `flush_dns_renew`, cooldown 30 detik), `temp_unlock_tools` (verifikasi `security.dat` + shared `AuthRateLimiter`), dan `relock_tools`.
* **⚡ Named Pipe IPC On-Demand Actions (`force_update` & `install_rustdesk`) (v0.6.4):**
  * Memperluas Named Pipe `\\.\pipe\ITMSAgentControl` (tetap wajib lolos verifikasi Tamper Protection Password & anti brute-force):
  * **`"force_update"`:** Langsung memicu pengecekan & eksekusi OTA Auto-Updater (`updater.rs`) tanpa menunggu timer interval, mengembalikan JSON status `update_status` (`"updating"` / `"up_to_date"` / `"error"`).
  * **`"install_rustdesk"`:** Langsung memicu handler `INSTALL_RUSTDESK` (`remote_support.rs`) secara *asynchronous* di background menggunakan konfigurasi server terakhir dari siklus heartbeat (dengan proteksi anti-double-install).
* **📸 On-Demand Desktop Forensic Screenshot (`CAPTURE_SCREENSHOT`) & RustDesk Unattended Hardening (v0.6.3):**
  * **Session 0 Isolation Bridge (`src/screenshot.rs`):** Saat menerima `remote_command = "CAPTURE_SCREENSHOT"`, service `LocalSystem` mendeteksi sesi konsol aktif (`WTSGetActiveConsoleSessionId` + `WTSActive` + `WTSUserName`), meluncurkan child process kilat `itms-agents-daemon.exe --capture-screen <tmp>` di sesi user via `WTSQueryUserToken` + `CreateProcessAsUserW` (`winsta0\default`, `CREATE_NO_WINDOW`, timeout 10 detik), melewati otomatis saat Lock Screen / Screensaver / frame hitam, lalu menangkap layar via GDI `BitBlt` (DPI-aware), resize maks `1280px`, kompres JPEG quality 70, dan unggah ke `POST /network/api/telemetry/screenshot/` (menghormati HTTP `403` Privacy Guard tanpa retry).
  * **RustDesk `unattended` vs `attended` & Central Permanent Password:** Menyelaraskan `approve-mode` (`password` vs `click`) dan `verification-method` (`use-permanent-password` vs `use-temporary-password`), serta menerapkan `unattended_password` secara idempoten lewat SHA-256 cache (`C:\ProgramData\ITMS\rustdesk_pwd.hash`) via `rustdesk.exe --password` dari `LocalSystem`.
  * **Anti-Stop Hardening Windows Service `RustDesk`:** Jika `harden_rustdesk_service = true`, menerapkan SDDL DACL Lock (`SY` Full Control; `BA`/`IU`/`SU` Read/Query Only) dan SCM Auto-Recovery (`restart/5000`) secara idempoten agar user standar maupun Local Admin tidak bisa menghentikan service RustDesk dari taskbar tray.
* **🔐 Central Password Sync & SYSTEM-Only Security Cache (v0.6.2):** Menutup celah edit `agent.toml` via Notepad — `admin_password_hash` kini disinkronkan otomatis dari heartbeat ITMS Pro (`security_config`) ke `C:\ProgramData\ITMS\security.dat` dengan NTFS ACL terkunci `SYSTEM:(F)` (*Access Denied* bagi user biasa maupun Local Admin). Named Pipe IPC hanya membaca dari `security.dat`.
* **🔒 Enterprise Anti-Stop / Anti-Disable Hardening & Fast OTA Self-Healing (v0.6.1):**
  * **Dual-Layer OTA Restart & Fast Graceful Shutdown (< 1–5 detik):** Menghapus `timeout /t` (yang gagal di Session 0), mengganti seluruh sleep panjang dengan `tokio::select!` + `Notify` dan hard timeout 5 detik, lalu memicu Native Windows SCM Recovery (`ServiceSpecific(42)` + `failureflag=1`) beserta detached polling fallback helper.
  * **4-Level User-Mode Tamper Protection (Opsi 2 — Zero Kernel Driver / Anti-BSOD):** Berjalan otomatis (*Self-Configuring / Zero-Reinstall*) saat service menyala:
    1. Windows Service Recovery (`sc failure` restart 3s/10s/30s + `failureflag=1`).
    2. Penghapusan `ServiceControlAccept::STOP` di SCM (tombol Stop mati di `services.msc`).
    3. SDDL DACL Lockdown (`SY` = Full Control; `BA`/`IU`/`SU` = Query/Read Only — mencabut `WP`, `DC`, `SD`).
    4. Windows Scheduled Task `ITMSAgentWatchdog` (`SYSTEM`, tiap 5 menit + OnStart) yang memulihkan `StartType=Automatic`, SDDL Lock, dan menyalakan service jika mati (tetap menghormati `C:\ProgramData\ITMS\maintenance.lock`).
  * **Portable Password-Protected Admin Control GUI (`admin-tools/itms-agent-control.exe`):** Aplikasi GUI terpisah (`egui`/`eframe`, UAC `requireAdministrator`, zero external runtime, **tidak masuk ke `.zip` PC user**) yang berkomunikasi via Named Pipe `\\.\pipe\ITMSAgentControl` (DACL `SYSTEM` + `Administrators`, verifikasi salted SHA-256 + anti brute-force) untuk *Stop Maintenance*, *Restart*, *Start & Re-Lock*, dan *Authorized Uninstall*.
* **📥 Controlled Silent Install RustDesk (`INSTALL_RUSTDESK`) (v0.6.0):** Modul `remote_support` kini mendukung perintah jarak jauh `remote_command = "INSTALL_RUSTDESK"` dari respons heartbeat ITMS-Pro:
  * **Anti-Double-Install Guard:** Berjalan asinkron di background task (`tokio::spawn`) dengan proteksi `AtomicBool` agar tidak terjadi instalasi ganda.
  * **Unduh Aman & Verifikasi SHA-256 100%:** Mendukung `installer_download_url` relatif/absolut dengan header autentikasi (`X-ITMS-Agent-Key`, `X-ITMS-Agent-Token`, `X-Machine-UUID`), menyimpan ke `%PROGRAMDATA%\ITMS\tmp\rustdesk-installer.exe`, dan langsung abort + hapus file jika hash SHA-256 tidak cocok.
  * **Zero-Touch Provisioning:** Menjalankan `--silent-install`, membersihkan file sementara, lalu otomatis menerapkan `RustDesk2.toml` (`id_server`, `relay_server`, `public_key`, `remote_policy`) sehingga `rustdesk_id` dan status `"running"` langsung terlaporkan di heartbeat berikutnya.
* **🖥️ Remote Support (RustDesk) Discovery & Idempotent Auto-Config (v0.5.0):** Modul `remote_support` untuk orkestrasi RustDesk Self-Hosted secara dinamis (*zero-hardcode*, 100% multi-client dari respons heartbeat ITMS-Pro):
  * **Discovery Otomatis:** Mendeteksi status instalasi & Windows Service `RustDesk` (`running` / `stopped` / `not_installed`) serta membaca `RustDesk ID` dari `RustDesk.toml` (prioritas Session 0) dengan fallback `rustdesk.exe --get-id`.
  * **Auto-Inject Config & Policy Enforcement:** Menyelaraskan `RustDesk2.toml` (`rendezvous_server`, `custom-rendezvous-server`, `relay-server`, `key`) sambil mempertahankan seluruh field existing, serta menegakkan kebijakan `attended`, `unattended`, dan `disabled` (menghentikan service).
  * **Idempotent & Anti-Restart-Loop:** Hanya menulis ulang `RustDesk2.toml` dan merestart service `RustDesk` jika nilai konfigurasi benar-benar berubah.

* **🌐 Real Browser History Scanner (v0.4.0):** Modul `browser_history` yang secara periodik (tiap 2 menit) membaca database SQLite `History` milik **Google Chrome** & **Microsoft Edge** pada seluruh profil `C:\Users\*` (`Default` & `Profile *`) menggunakan *safe read-only temp copy* (tanpa mengunci browser yang sedang terbuka) dan *incremental watermark* lokal. Mengirimkan data kunjungan bersih (`browser_visits`: domain, judul halaman, nama browser, jumlah kunjungan, dan jam akses) ke ITMS-Pro.
* **🔒 Enterprise Browser Policy Enforcer (v0.4.0):** Modul `browser_policy` yang secara otomatis menerapkan Windows Enterprise Registry Policy (`HKLM`) untuk Chrome & Edge: menonaktifkan **DNS-over-HTTPS (`DnsOverHttpsMode = "off"`)** agar seluruh DNS lookup melewati Windows DNS Client, serta menonaktifkan mode **Incognito / InPrivate**.
* **🚀 Zero-Brick OTA Auto-Updater (v0.4.0):** Modul `updater` yang memungkinkan pembaruan binary agen secara otomatis dan aman lewat HTTPS port 443 tanpa intervensi manual di laptop karyawan (termasuk WFH):
  * Cek manifest SemVer berkala ke `GET /network/api/agent/latest-release/` (mendukung mode rollout `canary` & `all`).
  * Unduh binary ke `.new`, verifikasi integritas **SHA-256**, jalankan *smoke test* (`--version`), lakukan **Atomic Rename Swap** (`.exe` → `.old`, `.new` → `.exe` dengan rollback otomatis jika gagal), lalu restart service secara bersih dan hapus `.old` saat menyala kembali.
* **🛡️ Windows EventLog Real-Time Push Ingestion (v0.3.0):** Modul background subscriber pengawas Windows Event Log (`eventlog_watcher`) yang berjalan murni secara *event-driven* (**0% CPU idle**) via Win32 `EvtSubscribe` (`EvtSubscribeToFutureEvents`).
  * **Insiden Keamanan (Security Channel):** Menangkap Brute-Force Logon Failed (Event 4625), User Account Created (4720), User Deleted (4726), dan Account Lockout (4740).
  * **Kesehatan Sistem & Stabilitas (System Channel):** Menangkap Service Crash (7034), Service Stopped (7036 dengan filter kebisingan), File System NTFS Corrupt (55), Volume Disk Corrupt (98), Planned Restart/Shutdown (1074), dan Kernel-Power Dirty Reboot / BSOD / Mati Lampu (41).
  * **Prinsip Anti-Lokalisasi & Deterministik:** Deskripsi pesan dirangkai deterministik dalam Bahasa Inggris standar dari data mentah `<EventData>`, bebas kendala perbedaan bahasa sistem operasi.
  * **Ketahanan Offline (SQLite Buffer):** Disimpan ke tabel `event_log_queue` di `%PROGRAMDATA%\ITMS\buffer\telemetry_queue.db` (kuota 20 MB FIFO drop) dan otomatis di-drain secara bertahap (batch 50 entri) via endpoint `POST /network/api/logs/ingest/` dengan header ganda `X-ITMS-Agent-Key`, `X-ITMS-Agent-Token`, dan `X-Machine-UUID`.
* **🎯 Native IP Helper MAC Binding & Physical Interface Detection (v0.2.4):** Deteksi identitas antarmuka jaringan fisik (Wi-Fi / Ethernet) menggunakan Windows Native IP Helper API (`GetAdaptersAddresses`), mengorelasikan MAC address fisik secara akurat dengan rute IP outbound lokal aktif, serta memfilter adapter virtual yang tidak relevan (TAP, OpenVPN, Wi-Fi Direct Virtual Adapter, VPN tunnel) agar terhindar dari duplikasi entri IPAM.
* **🏷️ Device Identity Override Support (v0.2.4):** Mendukung konfigurasi *override* IP, MAC address, dan Hostname melalui seksi `[device]` pada `agent.toml`, memudahkan pengujian di luar jaringan kantor (WFH / remote) agar telemetri tetap terpetakan ke entri endpoint kantor yang tepat.
* **🛡️ Windows Internal Process Filtering & Noise Suppression (v0.2.3):** Mengabaikan koneksi proses sistem Windows internal (`mpcmdrun.exe`, `svchost.exe`, `textinputhost.exe`, `msmpeng.exe`, `searchhost.exe`, `smartscreen.exe`, PID 0, PID 4, dll.) dan mencegah pengiriman proses yang gagal di-resolve namanya (`pid_*.exe`), menjaga database ITMS-Pro tetap bersih.
* **🔧 Robust Windows Service Installer (v0.2.3+):** Skrip `install-service.bat` dan wrapper Service Control Manager native menggunakan sintaks parameter `sc.exe` yang tepat dengan evaluasi errorlevel aman, memastikan instalasi dan *auto-start* service berjalan mulus.
* **⚡ Two-Way Command Queue & On-Demand Audit (v0.2.2):** Menerima instruksi instan `TRIGGER_FULL_SCAN` dari dashboard web ITMS-Pro (Django) saat admin mengklik tombol `[⚡ Sinkronkan]`, langsung memicu audit hardware & inventaris software secara *real-time* tanpa menunggu siklus 24 jam.
* **📊 Windows Native TCPIP Traffic Accounting Engine (v0.2.1+):** Menangkap byte riil TCP/UDP data transfer via kernel Windows *Event Tracing for Windows* (ETW Provider: `Microsoft-Windows-TCPIP`) tanpa driver pihak ketiga (*zero Npcap/WinPcap*), mengagregasikan volume traffic fisik per domain dan proses aplikasi.
* **🌐 Windows DNS ETW Sniffer Engine:** Menangkap query DNS via ETW (`Microsoft-Windows-DNS-Client`, Event ID 3008) beserta Process ID (PID) pemanggil, bahkan pada mode *Incognito* / *DoH*.
* **🕒 Active Window & Screen Time Tracker:** Pelacakan durasi aktif jendela aplikasi dan judul situs browser dengan deteksi otomatis status *User Idle* (> 5 menit tidak ada input mouse/keyboard).
* **💻 Hardware & OS Specification Extractor:** Ekstraksi otomatis Manufacturer, Model, BIOS Serial Number / Service Tag, OS Edition & Build, CPU (Cores/Threads), Total RAM (MB), GPU Display Adapter, dan partisi drive storage (`C:`, `D:`, free space).
* **📦 Installed Software Inventory Audit Scanner:** Pemindaian seluruh aplikasi terinstal di Windows Registry (HKLM 64-bit, WOW6432Node, HKCU per-user) dengan sinkronisasi otomatis ke database pusat.
* **💾 Offline-First FIFO Storage Buffer:** Menyimpan antrean telemetri ke database lokal SQLite (`%PROGRAMDATA%\ITMS\buffer\telemetry_queue.db`) saat koneksi terputus dan otomatis di-drain saat kembali online.
* **🛡️ Kinerja Ringan & Aman (Non-Intrusive):**
  * Ukuran binary tunggal: **~3.6 MB** (*zero external DLL*).
  * Penggunaan memori: **< 15 MB RAM**, beban CPU idle: **< 0.1%**.
  * Tidak menggunakan driver packet capture pihak ketiga (tanpa WinPcap/Npcap), tanpa keylogger, screenshot murni *on-demand* dengan Privacy Guard server, dan 100% patuh Microsoft Defender & UU PDP.

---

## 🚀 Panduan Instalasi Cepat

### 1. Unduh Berkas Rilis
Unduh paket rilis terbaru di tab [**Releases**](https://github.com/Hendrajuni/itms-agents-daemon/releases/latest) atau gunakan folder [`releases/v0.9.1/`](releases/v0.9.1/) / [`releases/latest/`](releases/latest/) (tersedia bundel **`windows-x64`** dan **`windows-x86`**).

### 2. Konfigurasi `agent.toml`
Salin template `agent.toml.example` menjadi `agent.toml` pada folder instalasi atau ke `%PROGRAMDATA%\ITMS\agent.toml`:
```toml
[server]
# Gunakan domain publik atau IP VPS ITMS
url = "https://itms.domain-anda.com/network/api/telemetry/push/"
# Sesuaikan dengan ITMS_AGENT_SECRET_KEY pada file .env server ITMS
agent_key = "GANTI_DENGAN_AGENT_SECRET_KEY_ANDA"
flusher_interval_secs = 60
batch_size = 100
request_timeout_secs = 15

[tracker]
window_sampling_secs = 3
idle_threshold_secs = 300

[storage]
db_path = "C:\\ProgramData\\ITMS\\buffer\\telemetry_queue.db"
max_db_size_mb = 50

[logging]
level = "info"

[device]
# Opsional: Override IP, MAC, atau Hostname untuk simulasi / environment pengujian khusus (misal WFH)
# override_ip = "192.168.1.155"
# override_mac = "D0:39:57:7C:BB:67"
# override_hostname = "DESKTOP-SM73UFF"

[policy]
enforce_browser_policy = true
block_incognito = true
block_guest_mode = true
block_delete_history = true
block_dns_over_https = true
block_browser_extensions = true
browser_history_interval_secs = 120
enforce_user_lockdown = false
blocked_portable_exes = ["powershell.exe", "powershell_ise.exe", "pwsh.exe", "opera.exe", "brave.exe", "tor.exe"]
windows_update_mode = "default"
block_driver_updates = false

[updater]
enabled = true
check_interval_secs = 3600
```

### 3. Jalankan Agent

#### Opsi A: Daftarkan sebagai Windows Service (Permanen di Background)
Klik kanan file **`install-service.bat`** lalu pilih **"Run as Administrator"**.  
Service akan terdaftar sebagai `ITMSAgentService` dengan tipe startup `Automatic` (berjalan terus di background).

* Untuk menyalakan: Jalankan `start-service.bat` atau via PowerShell: `Start-Service ITMSAgentService`
* Untuk mematikan: Jalankan `stop-service.bat` atau via PowerShell: `Stop-Service ITMSAgentService`
* Untuk mencabut service: Klik kanan `uninstall-service.bat` -> **"Run as Administrator"**.

#### Opsi B: Mode Interaktif / Debug (Konsol Foreground)
Jalankan file **`run-interactive.bat`** atau melalui terminal:
```powershell
.\itms-agents-daemon.exe run
```
Tekan `Ctrl + C` untuk keluar secara aman.

---

## 🏗️ Struktur Proyek

```text
itms-agents-daemon/
├── config/                     # Template konfigurasi agent (agent.toml.example)
├── releases/                   # Bundel rilis binary & script instalasi
│   ├── v0.9.1/                 # Arsip rilis v0.9.1 (x64 & x86 ZIP user tanpa GUI + admin-tools/itms-agent-control.exe)
│   └── latest/                 # Salinan rilis terbaru (v0.9.1)
├── src/                        # Kode sumber Rust
│   ├── bin/
│   │   └── itms-agent-control.rs # Standalone Portable Admin Control GUI (eframe/egui, UAC Admin)
│   ├── browser_history.rs      # Safe Chrome/Edge SQLite History scanner & watermark
│   ├── browser_policy.rs       # HKLM Browser Policy (Chrome/Edge/Firefox) & HKU Per-User Lockdown + Auto Re-Lock
│   ├── classifier.rs           # Domain normalizer & FQDN classifier
│   ├── config.rs               # TOML configuration loader, policy, updater & [security] settings
│   ├── control_ipc.rs          # Named Pipe IPC server (\\.\pipe\ITMSAgentControl) + anti brute-force
│   ├── dns_etw.rs              # Event Tracing for Windows DNS sniffer
│   ├── eventlog_watcher.rs     # Windows EventLog push-subscriber (Security & System)
│   ├── flusher.rs              # HTTP batch flusher (activities, browser_visits, event logs & RustDesk sync)
│   ├── hardening.rs            # 4-Level Tamper Protection (Recovery, SDDL Lock, Watchdog, Password Hash)
│   ├── hardware.rs             # Endpoint identity (IP Helper API MAC & UUID + generic SMBIOS blacklist) & metrics
│   ├── logging.rs              # Rolling file logger (C:\ProgramData\ITMS\logs\itms-agent.log, 5 MB / 5 hari)
│   ├── main.rs                 # CLI entry point & worker coordinator
│   ├── net_etw.rs              # Kernel TCPIP event stream accounting (ETW)
│   ├── patch_scanner.rs        # Native Windows Update Agent (WUA) Patch Management Engine + WUMT Guard
│   ├── remote_support.rs       # RustDesk discovery, idempotent RustDesk2.toml, unattended pwd & service hardening
│   ├── screenshot.rs           # Session-0 safe on-demand forensic screenshot capture (GDI BitBlt + JPEG) & upload
│   ├── service.rs              # Windows Service Control Manager wrapper
│   ├── software.rs             # Windows Registry software audit scanner
│   ├── spec.rs                 # Hardware & OS specification extractor
│   ├── storage.rs              # SQLite FIFO queue, browser visits queue & watermarks
│   ├── traffic.rs              # Network traffic & DNS resolution aggregator
│   ├── updater.rs              # Zero-Brick OTA Auto-Updater (SHA-256 + X-Agent-Arch + smoke test + atomic swap)
│   ├── user_ipc.rs             # Dual Named Pipe server (\\.\pipe\ITMSAgentUser) untuk Tray App, Call IT & Quick Fix
│   ├── window_tracker.rs       # Foreground window title & user idle tracker
│   └── windows_update_policy.rs # Windows Update Control (WUMT/Sledgehammer, Full Block & Auto-Revert Simetris)
├── Cargo.toml                  # Rust dependencies & LTO profile configuration
└── README.md                   # Dokumentasi repositori
```

---

## 📄 Lisensi
Didistribusikan di bawah lisensi MIT. Lihat berkas `LICENSE` untuk informasi lebih lanjut.
