#![windows_subsystem = "windows"]

use eframe::egui;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const CONTROL_PIPE_NAME: &str = r"\\.\pipe\ITMSAgentControl";
const SERVICE_NAME: &str = "ITMSAgentService";
const WATCHDOG_TASK_NAME: &str = "ITMSAgentWatchdog";
const MAINTENANCE_LOCK_PATH: &str = r"C:\ProgramData\ITMS\maintenance.lock";
const SDDL_UNLOCKED: &str =
    "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlRequest {
    action: String,
    password: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AgentControlStatus {
    version: String,
    service_state: String,
    sddl_locked: bool,
    watchdog_active: bool,
    maintenance_mode: bool,
    machine_uuid: String,
    server_url: String,
    install_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlResponse {
    ok: bool,
    message: String,
    #[serde(default)]
    locked_until_secs: u64,
    #[serde(default)]
    status: Option<AgentControlStatus>,
}

// ============================================================================
// PORTABLE DISCOVERY (Deteksi otomatis path instalasi & agent.toml via Windows SCM)
// ============================================================================

fn detect_install_exe_from_scm() -> Option<PathBuf> {
    let out = Command::new("sc.exe")
        .args(["qc", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if line.contains("BINARY_PATH_NAME") {
            let val = line.split_once(':')?.1.trim();
            // Contoh: "\"D:\\...\\itms-agents-daemon.exe\" service" atau "C:\\...\\itms-agents-daemon.exe service"
            let exe_part = if let Some(rest) = val.strip_prefix('"') {
                rest.split('"').next().unwrap_or("")
            } else {
                val.split_whitespace().next().unwrap_or("")
            };
            if !exe_part.is_empty() {
                return Some(PathBuf::from(exe_part));
            }
        }
    }
    None
}

fn find_agent_toml_path(install_exe: Option<&Path>) -> Option<PathBuf> {
    if let Some(exe) = install_exe {
        if let Some(dir) = exe.parent() {
            let c1 = dir.join("config").join("agent.toml");
            if c1.exists() {
                return Some(c1);
            }
            let c2 = dir.join("agent.toml");
            if c2.exists() {
                return Some(c2);
            }
        }
    }
    let progdata = PathBuf::from(r"C:\ProgramData\ITMS\agent.toml");
    if progdata.exists() {
        return Some(progdata);
    }
    None
}

fn read_toml_security_and_server(toml_path: &Path) -> (String, String) {
    let Ok(content) = fs::read_to_string(toml_path) else {
        return (String::new(), String::new());
    };
    let Ok(table) = content.parse::<toml::Table>() else {
        return (String::new(), String::new());
    };
    let hash = table
        .get("security")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("admin_password_hash"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let url = table
        .get("server")
        .and_then(|v| v.as_table())
        .and_then(|t| t.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    (hash, url)
}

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

fn verify_password_local(password: &str, stored_hash: &str) -> bool {
    let stored = stored_hash.trim();
    if stored.is_empty() || password.is_empty() {
        return false;
    }
    let parts: Vec<&str> = stored.split('$').collect();
    let (iters, salt, expected_hex) = match parts.as_slice() {
        ["sha256-iter", iter_str, salt, expected_hex] => match iter_str.parse::<u32>() {
            Ok(i) if i > 0 && i <= 5_000_000 => (i, *salt, *expected_hex),
            _ => return false,
        },
        ["sha256", salt, expected_hex] => (1, *salt, *expected_hex),
        _ => return false,
    };

    let mut hasher = Sha256::new();
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(password.as_bytes());
    let mut acc = hasher.finalize();
    for _ in 1..iters {
        let mut h = Sha256::new();
        h.update(acc);
        h.update(salt.as_bytes());
        acc = h.finalize();
    }
    let actual = bytes_to_hex(&acc);
    constant_time_eq(actual.as_bytes(), expected_hex.to_lowercase().as_bytes())
}

fn query_local_service_state() -> String {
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

fn query_local_sddl_locked() -> bool {
    let Ok(out) = Command::new("sc.exe")
        .args(["sdshow", SERVICE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    if !out.status.success() {
        return false;
    }
    let upper = String::from_utf8_lossy(&out.stdout).to_uppercase();
    for ace in upper.split('(') {
        if let Some(body) = ace.split(')').next() {
            let parts: Vec<&str> = body.split(';').collect();
            if parts.len() >= 6 && parts[0] == "A" && parts[5].trim() == "BA" {
                let rights = parts[2];
                return !(rights.contains("WP")
                    || rights.contains("DC")
                    || rights.contains("SD")
                    || rights.contains("GA"));
            }
        }
    }
    false
}

fn query_local_watchdog_active() -> bool {
    Command::new("schtasks.exe")
        .args(["/Query", "/TN", WATCHDOG_TASK_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn build_offline_status() -> AgentControlStatus {
    let exe_opt = detect_install_exe_from_scm();
    let toml_opt = find_agent_toml_path(exe_opt.as_deref());
    let server_url = toml_opt
        .as_deref()
        .map(|p| read_toml_security_and_server(p).1)
        .unwrap_or_default();
    let version = exe_opt
        .as_deref()
        .and_then(|exe| {
            Command::new(exe)
                .arg("--version")
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .ok()
        })
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Unknown".to_string());

    AgentControlStatus {
        version,
        service_state: query_local_service_state(),
        sddl_locked: query_local_sddl_locked(),
        watchdog_active: query_local_watchdog_active(),
        maintenance_mode: Path::new(MAINTENANCE_LOCK_PATH).exists(),
        machine_uuid: "(Service Stopped)".to_string(),
        server_url,
        install_path: exe_opt
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_else(|| "(Tidak terdaftar di SCM)".to_string()),
    }
}

/// Mengirim request JSON ke Named Pipe `\\.\pipe\ITMSAgentControl`.
fn send_pipe_request(req: &ControlRequest) -> Result<ControlResponse, String> {
    let mut pipe = OpenOptions::new()
        .read(true)
        .write(true)
        .open(CONTROL_PIPE_NAME)
        .map_err(|e| format!("Named Pipe tidak dapat dihubungi ({}): {}", CONTROL_PIPE_NAME, e))?;

    let payload = serde_json::to_string(req).map_err(|e| e.to_string())?;
    pipe.write_all(payload.as_bytes())
        .map_err(|e| format!("Gagal mengirim request ke pipe: {}", e))?;
    pipe.flush().ok();

    let mut buf = vec![0u8; 8192];
    let n = pipe
        .read(&mut buf)
        .map_err(|e| format!("Gagal membaca respons dari pipe: {}", e))?;
    if n == 0 {
        return Err("Respons kosong dari daemon".to_string());
    }
    serde_json::from_slice::<ControlResponse>(&buf[..n])
        .map_err(|e| format!("Gagal parsing JSON respons daemon: {}", e))
}

// ============================================================================
// EGUI ADMIN CONTROL APPLICATION
// ============================================================================

struct AgentControlApp {
    authenticated: bool,
    offline_mode: bool,
    password_input: String,
    active_password: String,
    status: AgentControlStatus,
    feedback_msg: String,
    feedback_is_error: bool,
    confirm_uninstall: bool,
}

impl Default for AgentControlApp {
    fn default() -> Self {
        Self {
            authenticated: false,
            offline_mode: false,
            password_input: String::new(),
            active_password: String::new(),
            status: build_offline_status(),
            feedback_msg: String::new(),
            feedback_is_error: false,
            confirm_uninstall: false,
        }
    }
}

impl AgentControlApp {
    fn attempt_login(&mut self) {
        let pw = self.password_input.clone();
        if pw.is_empty() {
            self.feedback_msg = "Masukkan password Admin IT terlebih dahulu.".to_string();
            self.feedback_is_error = true;
            return;
        }

        let req = ControlRequest {
            action: "auth".to_string(),
            password: pw.clone(),
        };

        match send_pipe_request(&req) {
            Ok(resp) => {
                if resp.ok {
                    self.authenticated = true;
                    self.offline_mode = false;
                    self.active_password = pw;
                    self.password_input.clear();
                    if let Some(st) = resp.status {
                        self.status = st;
                    }
                    self.feedback_msg = "Terhubung ke ITMSAgentService via Named Pipe.".to_string();
                    self.feedback_is_error = false;
                } else {
                    self.feedback_msg = resp.message;
                    self.feedback_is_error = true;
                }
            }
            Err(_) => {
                // Fallback Offline Mode: jika service sedang Stopped (Maintenance Mode), verifikasi via agent.toml lokal
                let exe_opt = detect_install_exe_from_scm();
                let toml_opt = find_agent_toml_path(exe_opt.as_deref());
                let Some(toml_path) = toml_opt else {
                    self.feedback_msg =
                        "Daemon sedang berhenti dan file agent.toml tidak ditemukan.".to_string();
                    self.feedback_is_error = true;
                    return;
                };
                let (stored_hash, _) = read_toml_security_and_server(&toml_path);
                if stored_hash.is_empty() {
                    self.feedback_msg =
                        "admin_password_hash belum dikonfigurasi di [security] agent.toml."
                            .to_string();
                    self.feedback_is_error = true;
                    return;
                }
                if verify_password_local(&pw, &stored_hash) {
                    self.authenticated = true;
                    self.offline_mode = true;
                    self.active_password = pw;
                    self.password_input.clear();
                    self.status = build_offline_status();
                    self.feedback_msg =
                        "Mode Offline (Service Stopped) — terautentikasi via agent.toml lokal."
                            .to_string();
                    self.feedback_is_error = false;
                } else {
                    self.feedback_msg = "Password Admin IT salah!".to_string();
                    self.feedback_is_error = true;
                }
            }
        }
    }

    fn refresh_status(&mut self) {
        let req = ControlRequest {
            action: "status".to_string(),
            password: self.active_password.clone(),
        };
        match send_pipe_request(&req) {
            Ok(resp) if resp.ok => {
                self.offline_mode = false;
                if let Some(st) = resp.status {
                    self.status = st;
                }
                self.feedback_msg = "Status diperbarui (Live Named Pipe).".to_string();
                self.feedback_is_error = false;
            }
            _ => {
                self.offline_mode = true;
                self.status = build_offline_status();
                self.feedback_msg = "Status diperbarui (Service Offline / Stopped).".to_string();
                self.feedback_is_error = false;
            }
        }
    }

    fn execute_action(&mut self, action: &str) {
        let req = ControlRequest {
            action: action.to_string(),
            password: self.active_password.clone(),
        };

        match send_pipe_request(&req) {
            Ok(resp) => {
                self.feedback_msg = resp.message;
                self.feedback_is_error = !resp.ok;
                if let Some(st) = resp.status {
                    self.status = st;
                }
                if action == "stop_maintenance" || action == "uninstall" {
                    std::thread::sleep(std::time::Duration::from_millis(800));
                    self.status = build_offline_status();
                    self.offline_mode = true;
                }
            }
            Err(_) => {
                // Handle aksi lokal saat service sedang Stopped (Maintenance Mode)
                match action {
                    "start_relock" => {
                        let _ = fs::remove_file(MAINTENANCE_LOCK_PATH);
                        let out = Command::new("sc.exe")
                            .args(["start", SERVICE_NAME])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        match out {
                            Ok(o) if o.status.success() => {
                                std::thread::sleep(std::time::Duration::from_secs(2));
                                self.refresh_status();
                                self.feedback_msg = "Service dinyalakan kembali & proteksi SDDL + Watchdog otomatis terkunci.".to_string();
                                self.feedback_is_error = false;
                            }
                            Ok(o) => {
                                self.feedback_msg = format!(
                                    "Gagal menyalakan service: {}",
                                    String::from_utf8_lossy(&o.stdout).trim()
                                );
                                self.feedback_is_error = true;
                            }
                            Err(e) => {
                                self.feedback_msg = format!("Error sc start: {}", e);
                                self.feedback_is_error = true;
                            }
                        }
                    }
                    "uninstall" => {
                        let _ = Command::new("schtasks.exe")
                            .args(["/Delete", "/TN", WATCHDOG_TASK_NAME, "/F"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        let _ = Command::new("sc.exe")
                            .args(["sdset", SERVICE_NAME, SDDL_UNLOCKED])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        let _ = Command::new("sc.exe")
                            .args(["stop", SERVICE_NAME])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        let out = Command::new("sc.exe")
                            .args(["delete", SERVICE_NAME])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output();
                        let _ = fs::remove_file(MAINTENANCE_LOCK_PATH);
                        match out {
                            Ok(o) if o.status.success() => {
                                self.status = build_offline_status();
                                self.feedback_msg =
                                    "Authorized Uninstall berhasil: Watchdog & Windows Service telah dihapus."
                                        .to_string();
                                self.feedback_is_error = false;
                            }
                            Ok(o) => {
                                self.feedback_msg = format!(
                                    "sc delete gagal: {}",
                                    String::from_utf8_lossy(&o.stdout).trim()
                                );
                                self.feedback_is_error = true;
                            }
                            Err(e) => {
                                self.feedback_msg = format!("Error uninstall: {}", e);
                                self.feedback_is_error = true;
                            }
                        }
                    }
                    _ => {
                        self.feedback_msg =
                            "Service sedang berhenti (Named Pipe tidak aktif). Gunakan 'Start & Re-Lock' terlebih dahulu."
                                .to_string();
                        self.feedback_is_error = true;
                    }
                }
            }
        }
    }
}

impl eframe::App for AgentControlApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.add_space(6.0);
            ui.heading("ITMS Endpoint Agent — Admin Control Panel");
            ui.label(
                egui::RichText::new(format!(
                    "Portable IT Admin Tool v{} • Named Pipe IPC (Administrator)",
                    env!("CARGO_PKG_VERSION")
                ))
                .small()
                .weak(),
            );
            ui.separator();

            if !self.authenticated {
                ui.add_space(16.0);
                ui.group(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.heading("🔐 Login Password Admin IT");
                    ui.add_space(6.0);
                    ui.label("Masukkan password administrator ITMS untuk membuka kontrol proteksi endpoint:");
                    ui.add_space(8.0);

                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.password_input)
                            .password(true)
                            .hint_text("Password Admin IT...")
                            .desired_width(f32::INFINITY),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.attempt_login();
                    }

                    ui.add_space(10.0);
                    if ui
                        .add_sized([160.0, 32.0], egui::Button::new("🔓 Buka Kontrol"))
                        .clicked()
                    {
                        self.attempt_login();
                    }
                });
            } else {
                // Panel Status Real-Time
                ui.group(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.strong("📊 Status Endpoint Real-Time");
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("🔒 Kunci / Logout").clicked() {
                                self.authenticated = false;
                                self.active_password.clear();
                                self.confirm_uninstall = false;
                                self.feedback_msg.clear();
                            }
                            if ui.button("↻ Refresh").clicked() {
                                self.refresh_status();
                            }
                        });
                    });
                    ui.separator();

                    egui::Grid::new("status_grid")
                        .num_columns(2)
                        .spacing([16.0, 6.0])
                        .show(ui, |ui| {
                            ui.label("Versi Agent:");
                            ui.strong(&self.status.version);
                            ui.end_row();

                            ui.label("Status Service:");
                            let state_color = if self.status.service_state == "Running" {
                                egui::Color32::from_rgb(34, 197, 94)
                            } else {
                                egui::Color32::from_rgb(239, 68, 68)
                            };
                            ui.colored_label(state_color, &self.status.service_state);
                            ui.end_row();

                            ui.label("SDDL DACL Lock:");
                            if self.status.sddl_locked {
                                ui.colored_label(egui::Color32::from_rgb(34, 197, 94), "LOCKED (Enterprise)");
                            } else {
                                ui.colored_label(egui::Color32::from_rgb(245, 158, 11), "UNLOCKED (Maintenance)");
                            }
                            ui.end_row();

                            ui.label("Watchdog Task:");
                            let wd_text = if self.status.maintenance_mode {
                                "PAUSED (maintenance.lock)"
                            } else if self.status.watchdog_active {
                                "ACTIVE (SYSTEM, 5m + OnStart)"
                            } else {
                                "INACTIVE"
                            };
                            ui.label(wd_text);
                            ui.end_row();

                            ui.label("Machine UUID:");
                            ui.monospace(&self.status.machine_uuid);
                            ui.end_row();

                            ui.label("Server URL:");
                            ui.label(&self.status.server_url);
                            ui.end_row();

                            ui.label("Install Path (SCM):");
                            ui.small(&self.status.install_path);
                            ui.end_row();
                        });
                });

                ui.add_space(10.0);

                // Tombol Aksi Terotorisasi
                ui.group(|ui| {
                    ui.set_min_width(ui.available_width());
                    ui.strong("⚡ Aksi Administrasi Terotorisasi");
                    ui.add_space(8.0);

                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_sized([225.0, 34.0], egui::Button::new("🛑 Stop Service (Maintenance)"))
                            .clicked()
                        {
                            self.confirm_uninstall = false;
                            self.execute_action("stop_maintenance");
                        }
                        if ui
                            .add_sized([225.0, 34.0], egui::Button::new("🔄 Restart Service"))
                            .clicked()
                        {
                            self.confirm_uninstall = false;
                            self.execute_action("restart");
                        }
                    });

                    ui.add_space(6.0);

                    ui.horizontal_wrapped(|ui| {
                        if ui
                            .add_sized([225.0, 34.0], egui::Button::new("🔒 Start & Re-Lock Protection"))
                            .clicked()
                        {
                            self.confirm_uninstall = false;
                            self.execute_action("start_relock");
                        }
                        if ui
                            .add_sized(
                                [225.0, 34.0],
                                egui::Button::new(
                                    egui::RichText::new("🗑 Authorized Uninstall")
                                        .color(egui::Color32::from_rgb(239, 68, 68)),
                                ),
                            )
                            .clicked()
                        {
                            self.confirm_uninstall = true;
                        }
                    });

                    if self.confirm_uninstall {
                        ui.add_space(8.0);
                        ui.separator();
                        ui.colored_label(
                            egui::Color32::from_rgb(239, 68, 68),
                            "Konfirmasi: Hapus Watchdog Task, buka SDDL, hentikan & hapus ITMSAgentService?",
                        );
                        ui.horizontal(|ui| {
                            if ui.button("Ya, Uninstall Sekarang").clicked() {
                                self.confirm_uninstall = false;
                                self.execute_action("uninstall");
                            }
                            if ui.button("Batal").clicked() {
                                self.confirm_uninstall = false;
                            }
                        });
                    }
                });
            }

            if !self.feedback_msg.is_empty() {
                ui.add_space(10.0);
                let color = if self.feedback_is_error {
                    egui::Color32::from_rgb(239, 68, 68)
                } else {
                    egui::Color32::from_rgb(34, 197, 94)
                };
                ui.colored_label(color, &self.feedback_msg);
            }
        });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([520.0, 470.0])
            .with_min_inner_size([480.0, 420.0])
            .with_resizable(true),
        ..Default::default()
    };

    eframe::run_native(
        "ITMS Agent Control Panel",
        options,
        Box::new(|_cc| Ok(Box::new(AgentControlApp::default()))),
    )
}
