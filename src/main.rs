mod browser_history;
mod browser_policy;
mod classifier;
mod config;
mod control_ipc;
mod dns_etw;
pub mod eventlog_watcher;
mod flusher;
mod hardening;
mod hardware;
mod logging;
mod net_etw;
mod patch_scanner;
mod remote_support;
mod screenshot;
mod service;
mod software;
mod spec;
mod storage;
pub mod traffic;
mod updater;
mod user_ipc;
mod window_tracker;
mod windows_update_policy;

use browser_history::BrowserHistoryScanner;
use classifier::is_ignored_network_process_or_domain;
use chrono::Utc;
use config::AgentConfig;
use dns_etw::DnsEtwSniffer;
use eventlog_watcher::EventLogWatcher;
use flusher::TelemetryFlusher;
use hardware::HardwareCollector;
use net_etw::NetEtwConsumer;
use storage::{ActivityRecord, EventLogRecord, TelemetryStorage};
use traffic::{DnsResolutionCache, TrafficAggregator};
use updater::OtaUpdater;
use window_tracker::WindowTracker;

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let command = args.get(1).map(|s| s.as_str()).unwrap_or("run");

    // Inisialisasi logging berbasis file (C:\ProgramData\ITMS\logs\itms-agent.log) + [logging] level dari agent.toml.
    // - Mode `--service` / `service`: tulis ke file log saja (tanpa ANSI).
    // - Mode interaktif (`run`, `watchdog-check`, dll.): tulis ke stdout DAN file log.
    // - CLI utility ringan (`--version`, `--help`, `hash-password`, `--capture-screen`): tidak menyentuh file log.
    match command {
        "service" | "--service" => {
            let cfg = AgentConfig::load_or_default();
            logging::init_logging(&cfg.logging.level, false);
        }
        "run" | "watchdog-check" | "--watchdog-check" | "install" | "uninstall" | "start"
        | "stop" | "emergency-unlock" | "--emergency-unlock" => {
            let cfg = AgentConfig::load_or_default();
            logging::init_logging(&cfg.logging.level, true);
        }
        _ => {}
    }

    match command {
        "install" => {
            service::install_service()?;
        }
        "uninstall" => {
            service::uninstall_service()?;
        }
        "start" => {
            service::start_service()?;
        }
        "stop" => {
            service::stop_service()?;
        }
        "service" | "--service" => {
            // Dipanggil langsung oleh Windows Service Control Manager (SCM)
            service::run_as_service()?;
        }
        "watchdog-check" | "--watchdog-check" => {
            // Dipanggil oleh Windows Scheduled Task ITMSAgentWatchdog (NT AUTHORITY\SYSTEM)
            hardening::run_watchdog_check();
        }
        "emergency-unlock" | "--emergency-unlock" => {
            // Prosedur darurat offline (dijalankan via PsExec -s sebagai SYSTEM)
            hardening::run_emergency_unlock();
        }
        "--capture-screen" | "capture-screen" => {
            // Child process kilat di sesi user aktif untuk menangkap layar (mengatasi Session 0 Isolation)
            let Some(out_path) = args.get(2) else {
                eprintln!("Penggunaan: itms-agents-daemon --capture-screen <temp_image_path>");
                std::process::exit(2);
            };
            let code = screenshot::run_capture_screen_cli(out_path);
            std::process::exit(code);
        }
        "hash-password" | "--hash-password" => {
            let password = if let Some(arg_pw) = args.get(2) {
                arg_pw.clone()
            } else {
                use std::io::Write;
                print!("Masukkan password Admin IT baru: ");
                let _ = std::io::stdout().flush();
                let mut input = String::new();
                std::io::stdin().read_line(&mut input)?;
                input.trim().to_string()
            };
            if password.len() < 6 {
                eprintln!("[ERROR] Password minimal 6 karakter.");
                std::process::exit(1);
            }
            let hashed = hardening::hash_admin_password(&password);
            println!("Salin baris berikut ke seksi [security] pada file agent.toml:\n");
            println!("[security]");
            println!("admin_password_hash = \"{}\"", hashed);
        }
        "run" => {
            // Mode interaktif/console (debug)
            println!("======================================================");
            println!("  ITMS Endpoint Agent Daemon (v{})", env!("CARGO_PKG_VERSION"));
            println!("  Mode: Interactive Console / Debug Mode");
            println!("======================================================");

            let stop_signal = Arc::new(AtomicBool::new(false));
            let stop_notify = Arc::new(Notify::new());
            let exit_code = Arc::new(AtomicU32::new(0));
            let stop_signal_ctrlc = stop_signal.clone();
            let stop_notify_ctrlc = stop_notify.clone();

            tokio::spawn(async move {
                if tokio::signal::ctrl_c().await.is_ok() {
                    info!("Menerima Ctrl+C. Memulai proses graceful shutdown...");
                    stop_signal_ctrlc.store(true, Ordering::SeqCst);
                    stop_notify_ctrlc.notify_waiters();
                }
            });

            run_daemon_loops(stop_signal, stop_notify, exit_code, true).await;
        }
        "--version" | "-v" => {
            println!("itms-agents-daemon v{}", env!("CARGO_PKG_VERSION"));
        }
        "--help" | "-h" | _ => {
            println!("ITMS Endpoint Agent Daemon v{}", env!("CARGO_PKG_VERSION"));
            println!("Penggunaan:");
            println!("  itms-agents-daemon run               Jalankan di foreground (interactive/debug)");
            println!("  itms-agents-daemon install           Daftarkan sebagai Windows Service (Automatic)");
            println!("  itms-agents-daemon uninstall         Hapus Windows Service");
            println!("  itms-agents-daemon start             Mulai Windows Service");
            println!("  itms-agents-daemon stop              Hentikan Windows Service");
            println!("  itms-agents-daemon hash-password     Buat hash password Admin IT untuk agent.toml");
            println!("  itms-agents-daemon watchdog-check    Self-healing check (dipanggil Task Scheduler)");
            println!("  itms-agents-daemon emergency-unlock  Darurat buka SDDL lock (via PsExec -s)");
            println!("  itms-agents-daemon --version         Tampilkan versi aplikasi");
        }
    }

    Ok(())
}

/// Menjalankan loop daemon utama (Window Tracker, DNS ETW, TCPIP Traffic Engine, EventLog, Flusher, Browser History, OTA Updater, dan Control IPC)
pub async fn run_daemon_loops(
    stop_signal: Arc<AtomicBool>,
    stop_notify: Arc<Notify>,
    exit_code: Arc<AtomicU32>,
    enable_control_ipc: bool,
) {
    info!("=======================================================");
    info!("  ITMS Endpoint Agent Daemon v{}", env!("CARGO_PKG_VERSION"));
    info!("=======================================================");
    // Bersihkan sisa binary `.old` setelah OTA update sebelumnya (jika ada)
    updater::cleanup_old_binaries();

    let (cfg, config_path) = AgentConfig::load_with_path();
    info!(
        "Konfigurasi berhasil dimuat ({}). Target server: {}",
        config_path.display(),
        cfg.server.url
    );

    // Terapkan atau bersihkan (Auto-Revert) Enterprise Browser Policy (HKLM: Chrome, Edge, Firefox)
    browser_policy::enforce_enterprise_browser_policies(&cfg.policy);

    // Inisialisasi & terapkan Per-User OS/Portable Lockdown (HKU\<SID> non-SYSTEM) jika diaktifkan
    browser_policy::init_user_lockdown(&cfg.policy);

    // Terapkan kebijakan Windows Update (WUMT/Sledgehammer / Full Block / Auto-Revert Simetris)
    windows_update_policy::enforce_windows_update_policy(&cfg.policy);

    let storage = match TelemetryStorage::new(&cfg.storage.db_path, cfg.storage.max_db_size_mb) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!("Gagal menginisialisasi SQLite buffer: {}", e);
            return;
        }
    };
    info!("SQLite queue storage aktif pada: {}", cfg.storage.db_path);

    let mut hardware = HardwareCollector::new();
    let identity = hardware.get_identity();
    let effective_ip = cfg.device.override_ip.as_deref().unwrap_or(&identity.ip_address);
    let effective_mac = cfg.device.override_mac.as_deref().unwrap_or(&identity.mac_address);
    let effective_hostname = cfg.device.override_hostname.as_deref().unwrap_or(&identity.hostname);
    info!(
        "Identitas Endpoint: Hostname={}, IP={}, MAC={}, UUID={}",
        effective_hostname, effective_ip, effective_mac, identity.machine_uuid
    );

    // Shared state lintas worker untuk Control IPC (`force_update` & `install_rustdesk`), OTA Updater, dan Flusher
    let updater_enabled = cfg.updater.enabled;
    let updater_worker = Arc::new(OtaUpdater::new(
        cfg.server.clone(),
        identity.machine_uuid.clone(),
        cfg.updater.check_interval_secs,
    ));
    let rustdesk_installing = Arc::new(AtomicBool::new(false));
    let last_rustdesk_config = Arc::new(std::sync::RwLock::new(None));
    let server_connected = Arc::new(AtomicBool::new(false));
    let shared_rate_limiter = Arc::new(std::sync::Mutex::new(control_ipc::AuthRateLimiter::default()));

    // 0. Jalankan Dual Named Pipe Servers:
    //    - \\.\pipe\ITMSAgentControl (Admin-only)
    //    - \\.\pipe\ITMSAgentUser    (Authenticated Users S-1-5-11 untuk itms-agent-tray.exe)
    if enable_control_ipc {
        let ipc_ctx = Arc::new(control_ipc::ControlIpcContext {
            machine_uuid: identity.machine_uuid.clone(),
            server_url: cfg.server.url.clone(),
            server_cfg: cfg.server.clone(),
            stop_signal: stop_signal.clone(),
            stop_notify: stop_notify.clone(),
            exit_code: exit_code.clone(),
            updater: updater_worker.clone(),
            last_rustdesk_config: last_rustdesk_config.clone(),
            rustdesk_installing: rustdesk_installing.clone(),
            runtime_handle: tokio::runtime::Handle::current(),
            rate_limiter: shared_rate_limiter.clone(),
        });
        control_ipc::spawn_control_ipc_server(ipc_ctx);

        let os_info = spec::SpecCollector::fetch_os_info_summary();
        let user_ctx = Arc::new(user_ipc::UserIpcContext::new(
            identity.machine_uuid.clone(),
            effective_hostname.to_string(),
            effective_ip.to_string(),
            effective_mac.to_string(),
            os_info,
            cfg.server.clone(),
            server_connected.clone(),
            stop_signal.clone(),
            tokio::runtime::Handle::current(),
            shared_rate_limiter.clone(),
        ));
        user_ipc::spawn_user_ipc_server(user_ctx);
    }

    // Inisialisasi In-Memory DNS Cache & Traffic Aggregator
    let dns_cache = DnsResolutionCache::new(10000, 1800); // 10.000 entri, TTL 30 menit
    let traffic_aggregator = TrafficAggregator::new();
    let active_browser_domain = Arc::new(std::sync::RwLock::new(None));

    // 1. Jalankan Foreground Window Tracker (dengan korelasi real bytes)
    let window_tracker = WindowTracker::new(
        cfg.tracker.clone(),
        storage.clone(),
        traffic_aggregator.clone(),
        active_browser_domain.clone(),
    );
    let stop_tracker = stop_signal.clone();
    let notify_tracker = stop_notify.clone();
    let tracker_handle = tokio::spawn(async move {
        window_tracker.run(stop_tracker, notify_tracker).await;
    });

    // 2. Jalankan DNS ETW Sniffer (dengan feeding IP resolusi ke DNS Cache)
    let dns_sniffer = DnsEtwSniffer::new(storage.clone(), dns_cache.clone());
    let stop_dns = stop_signal.clone();
    let dns_handle = tokio::spawn(async move {
        dns_sniffer.run(stop_dns).await;
    });

    // 3. Jalankan TCPIP & UDP Network Traffic Accounting Engine
    let net_consumer = NetEtwConsumer::new(
        dns_cache.clone(),
        traffic_aggregator.clone(),
        active_browser_domain.clone(),
    );
    let stop_net = stop_signal.clone();
    let net_handle = tokio::spawn(async move {
        net_consumer.run(stop_net).await;
    });

    // 4. Background Traffic Drain & DNS Cache Pruner Loop (setiap 10 detik, bangun instan saat shutdown)
    let bg_aggregator = traffic_aggregator.clone();
    let bg_storage = storage.clone();
    let bg_dns_cache = dns_cache.clone();
    let stop_bg = stop_signal.clone();
    let notify_bg = stop_notify.clone();
    let bg_handle = tokio::spawn(async move {
        let mut loop_count: u32 = 0;
        while !stop_bg.load(Ordering::Relaxed) {
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                _ = notify_bg.notified() => break,
            }
            if stop_bg.load(Ordering::Relaxed) {
                break;
            }

            loop_count = loop_count.wrapping_add(1);

            // Sinkronkan per-user lockdown tiap 60 detik (6 iterasi x 10s) agar user baru login ikut terproteksi
            if loop_count % 6 == 0 {
                browser_policy::sync_user_lockdown_if_active();
            }

            // Bersihkan DNS cache yang expired setiap 5 menit (30 iterasi x 10s)
            if loop_count % 30 == 0 {
                bg_dns_cache.prune_expired();
            }

            // Kuras traffic background yang tidak terafiliasi dengan window foreground
            let deltas = bg_aggregator.drain_deltas();
            for delta in deltas {
                // Abaikan proses internal Windows (mpcmdrun, svchost, textinputhost, dll) dan pid_*.exe
                if is_ignored_network_process_or_domain(&delta.domain)
                    || is_ignored_network_process_or_domain(&delta.app_name)
                {
                    continue;
                }

                let record = ActivityRecord {
                    id: None,
                    domain: delta.domain,
                    app_name: delta.app_name,
                    category: delta.category,
                    duration_seconds: 0, // background network activity
                    total_bytes: delta.total_bytes,
                    source_type: "agent".to_string(),
                    recorded_at: Utc::now().to_rfc3339(),
                };
                let _ = bg_storage.upsert_or_accumulate_activity(&record);
            }
        }
    });

    // 5. Jalankan Windows EventLog Ingestion Watcher (Security & System Push Subscriber)
    let (_eventlog_watcher, mut eventlog_rx) = EventLogWatcher::new(stop_signal.clone());
    let eventlog_storage = storage.clone();
    let stop_eventlog = stop_signal.clone();
    let effective_hostname_str = effective_hostname.to_string();
    let effective_ip_str = effective_ip.to_string();
    let machine_uuid_str = identity.machine_uuid.clone();

    let eventlog_handle = tokio::spawn(async move {
        info!("Windows EventLog subscriber worker aktif mendengarkan event...");
        while !stop_eventlog.load(Ordering::Relaxed) {
            match tokio::time::timeout(Duration::from_millis(500), eventlog_rx.recv()).await {
                Ok(Some(parsed)) => {
                    let record = EventLogRecord {
                        id: None,
                        timestamp: parsed.timestamp,
                        hostname: if effective_hostname_str != "localhost" && !effective_hostname_str.is_empty() {
                            effective_hostname_str.clone()
                        } else {
                            parsed.hostname
                        },
                        host_ip: effective_ip_str.clone(),
                        machine_uuid: machine_uuid_str.clone(),
                        event_id: parsed.event_id,
                        channel: parsed.channel,
                        severity: parsed.severity,
                        provider: parsed.provider,
                        message: parsed.message,
                        details_json: serde_json::to_string(&parsed.details).unwrap_or_else(|_| "{}".to_string()),
                        created_at: Utc::now().to_rfc3339(),
                    };

                    if let Err(e) = eventlog_storage.insert_event_log(&record) {
                        error!("Gagal menyimpan event log ke SQLite buffer: {}", e);
                    }
                }
                Ok(None) => break,
                Err(_) => {} // Timeout tick
            }
        }
        info!("Windows EventLog subscriber worker dihentikan.");
    });

    // 6. Jalankan HTTP Batch Flusher Loop (Telemetri Aktivitas & Windows EventLog)
    let flusher = TelemetryFlusher::new(
        cfg.server.clone(),
        cfg.device.clone(),
        storage.clone(),
        rustdesk_installing.clone(),
        last_rustdesk_config.clone(),
        server_connected.clone(),
        cfg.policy.clone(),
        config_path,
    );
    let flusher_interval = Duration::from_secs(cfg.server.flusher_interval_secs);
    let stop_flusher = stop_signal.clone();
    let notify_flusher = stop_notify.clone();

    let flusher_handle = tokio::spawn(async move {
        info!("Memulai HTTP Batch Flusher loop (interval: {:?})...", flusher_interval);

        // Pengiriman awal (Initial Sync) 2 detik setelah start untuk registrasi inventaris & pending logs
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(2)) => {}
            _ = notify_flusher.notified() => {
                info!("HTTP Batch Flusher loop dihentikan.");
                return;
            }
        }
        if !stop_flusher.load(Ordering::Relaxed) {
            if let Err(e) = flusher.flush_once(&mut hardware).await {
                warn!("Initial Telemetry & Inventory Sync tertunda (akan dicoba lagi pada siklus berikutnya): {}", e);
            }
            if let Err(e) = flusher.flush_event_logs(&mut hardware).await {
                warn!("Initial EventLog Sync tertunda: {}", e);
            }
        }

        while !stop_flusher.load(Ordering::Relaxed) {
            tokio::select! {
                _ = tokio::time::sleep(flusher_interval) => {}
                _ = notify_flusher.notified() => break,
            }
            if stop_flusher.load(Ordering::Relaxed) {
                break;
            }

            if let Err(e) = flusher.flush_once(&mut hardware).await {
                warn!("Gagal melakukan flush telemetri (akan dicoba lagi batch berikutnya): {}", e);
            }

            if let Err(e) = flusher.flush_event_logs(&mut hardware).await {
                warn!("Gagal melakukan flush event log (akan dicoba lagi batch berikutnya): {}", e);
            }
        }
        info!("HTTP Batch Flusher loop dihentikan.");
    });

    // 7. Jalankan Real Browser History Scanner (Chrome & Edge SQLite -> browser_visits)
    let browser_scanner = BrowserHistoryScanner::new(
        storage.clone(),
        cfg.policy.browser_history_interval_secs,
    );
    let stop_browser = stop_signal.clone();
    let notify_browser = stop_notify.clone();
    let browser_handle = tokio::spawn(async move {
        browser_scanner.run(stop_browser, notify_browser).await;
    });

    // 8. Jalankan OTA Auto-Updater (Zero-Brick SHA-256 + Atomic Swap + Native SCM Recovery)
    let stop_updater = stop_signal.clone();
    let notify_updater = stop_notify.clone();
    let exit_code_updater = exit_code.clone();
    let updater_bg = updater_worker.clone();
    let updater_handle = tokio::spawn(async move {
        if updater_enabled {
            updater_bg
                .run(stop_updater, notify_updater, exit_code_updater)
                .await;
        }
    });

    // Tunggu hingga sinyal stop aktif secara instan via Notify
    while !stop_signal.load(Ordering::Relaxed) {
        tokio::select! {
            _ = stop_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
        }
    }
    stop_notify.notify_waiters();

    info!("Menunggu seluruh worker tasks selesai menyimpan data (hard timeout 5 detik)...");
    let join_fut = async {
        let _ = tokio::join!(
            tracker_handle,
            dns_handle,
            net_handle,
            bg_handle,
            eventlog_handle,
            flusher_handle,
            browser_handle,
            updater_handle
        );
    };
    if tokio::time::timeout(Duration::from_secs(5), join_fut)
        .await
        .is_err()
    {
        warn!("Graceful shutdown mencapai hard timeout 5 detik; melanjutkan terminasi bersih.");
    }
    info!("ITMS Endpoint Agent Daemon sukses dimatikan.");
}
