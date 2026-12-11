use crate::hardening;
use std::ffi::OsString;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{error, info};
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

pub const SERVICE_NAME: &str = "ITMSAgentService";
pub const SERVICE_DISPLAY_NAME: &str = "ITMS Endpoint Telemetry Daemon";
pub const SERVICE_DESCRIPTION: &str = "ITMS Windows Endpoint Agent for Application and DNS Telemetry Tracking";

define_windows_service!(ffi_service_main, my_service_main);

pub fn run_as_service() -> Result<(), windows_service::Error> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn my_service_main(arguments: Vec<OsString>) {
    if let Err(e) = run_service(arguments) {
        error!("Error saat menjalankan service {}: {:?}", SERVICE_NAME, e);
    }
}

fn run_service(_arguments: Vec<OsString>) -> Result<(), Box<dyn std::error::Error>> {
    let stop_signal = Arc::new(AtomicBool::new(false));
    let stop_notify = Arc::new(Notify::new());
    let exit_code = Arc::new(AtomicU32::new(0));

    let stop_signal_handler = stop_signal.clone();
    let stop_notify_handler = stop_notify.clone();

    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!("Menerima sinyal Shutdown/Stop dari Windows Service Manager.");
                stop_signal_handler.store(true, Ordering::SeqCst);
                stop_notify_handler.notify_waiters();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

    // Level 2 Hardening: Hapus ServiceControlAccept::STOP dari controls_accepted
    // (hanya terima SHUTDOWN agar tombol Stop di services.msc mati / abu-abu).
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    // Self-Configuring Enterprise Hardening (Opsi 2 — Zero-Reinstall untuk endpoint eksisting)
    hardening::ensure_enterprise_hardening();

    // Jalankan Tokio runtime untuk memproses daemon
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let exit_code_loop = exit_code.clone();
    rt.block_on(async {
        crate::run_daemon_loops(stop_signal, stop_notify, exit_code_loop, true).await;
    });

    let final_code = exit_code.load(Ordering::SeqCst);
    let svc_exit_code = if final_code == 0 {
        ServiceExitCode::Win32(0)
    } else {
        // ExitCode khusus (misal 42 untuk OTA restart) memicu Native Windows SCM Recovery (failureflag=1)
        info!(
            "Melaporkan ServiceState::Stopped dengan ServiceSpecific({}) untuk memicu SCM Recovery.",
            final_code
        );
        ServiceExitCode::ServiceSpecific(final_code)
    };

    // Laporkan status STOPPED ke SCM
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: svc_exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })?;

    Ok(())
}

/// Helper instalasi service ke SCM menggunakan sc.exe bawaan Windows
pub fn install_service() -> Result<(), Box<dyn std::error::Error>> {
    let exe_path = std::env::current_exe()?;
    let exe_str = exe_path.to_string_lossy();

    info!("Mendaftarkan service {}...", SERVICE_NAME);
    let cmd_str = format!(
        "sc create {} binPath= \"\\\"{}\\\" service\" DisplayName= \"{}\" start= auto",
        SERVICE_NAME, exe_str, SERVICE_DISPLAY_NAME
    );

    let output = std::process::Command::new("cmd.exe")
        .args(["/c", &cmd_str])
        .output()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    println!("{}", stdout);

    if !output.status.success() || stdout.contains("FAILED") || stdout.contains("ERROR") {
        return Err(format!("Gagal mendaftarkan service ke Windows SCM: {}", stdout).into());
    }

    // Atur deskripsi service
    let desc_cmd = format!("sc description {} \"{}\"", SERVICE_NAME, SERVICE_DESCRIPTION);
    let _ = std::process::Command::new("cmd.exe")
        .args(["/c", &desc_cmd])
        .output();

    // Konfigurasi Windows Service Recovery (Level 1)
    let _ = hardening::configure_service_recovery();

    Ok(())
}

/// Helper uninstalasi service dari SCM
pub fn uninstall_service() -> Result<(), Box<dyn std::error::Error>> {
    info!("Menghapus service {}...", SERVICE_NAME);
    let output = std::process::Command::new("sc.exe")
        .args(["delete", SERVICE_NAME])
        .output()?;

    println!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

/// Helper memulai service via sc.exe
pub fn start_service() -> Result<(), Box<dyn std::error::Error>> {
    info!("Memulai service {}...", SERVICE_NAME);
    let output = std::process::Command::new("sc.exe")
        .args(["start", SERVICE_NAME])
        .output()?;

    println!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}

/// Helper menghentikan service via sc.exe
pub fn stop_service() -> Result<(), Box<dyn std::error::Error>> {
    info!("Menghentikan service {}...", SERVICE_NAME);
    let output = std::process::Command::new("sc.exe")
        .args(["stop", SERVICE_NAME])
        .output()?;

    println!("{}", String::from_utf8_lossy(&output.stdout));
    Ok(())
}
