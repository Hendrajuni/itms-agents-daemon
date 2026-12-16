use chrono::{Duration as ChronoDuration, Local};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;

pub const DEFAULT_LOG_DIR: &str = r"C:\ProgramData\ITMS\logs";
pub const LOG_FILE_NAME: &str = "itms-agent.log";
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024; // 5 MB per file
pub const MAX_LOG_RETENTION_DAYS: i64 = 5; // Simpan maks 5 hari terakhir
pub const MAX_ROTATED_FILES: usize = 5; // Maks 5 file arsip rotasi

/// Menormalisasi nilai `[logging] level` dari `agent.toml` menjadi level valid (`trace`/`debug`/`info`/`warn`/`error`).
pub fn normalize_log_level(level_str: &str) -> &'static str {
    match level_str.trim().to_ascii_lowercase().as_str() {
        "trace" => "trace",
        "debug" => "debug",
        "warn" | "warning" => "warn",
        "error" => "error",
        _ => "info",
    }
}

/// Membangun `EnvFilter` yang menghormati `RUST_LOG` (jika diset) atau `[logging] level` dari `agent.toml`,
/// sambil meredam noise crate HTTP/TLS internal (`hyper`, `reqwest`, `rustls`, `h2`).
pub fn build_env_filter(configured_level: &str) -> EnvFilter {
    if let Ok(env_filter) = EnvFilter::try_from_default_env() {
        return env_filter;
    }
    let lvl = normalize_log_level(configured_level);
    let directive = format!(
        "{},hyper=warn,hyper_util=warn,reqwest=warn,rustls=warn,h2=warn",
        lvl
    );
    EnvFilter::try_new(&directive).unwrap_or_else(|_| EnvFilter::new("info"))
}

struct RollingFileState {
    log_dir: PathBuf,
    max_bytes: u64,
    retention_days: i64,
    max_archives: usize,
    current_date: String,
    current_size: u64,
    file: Option<File>,
}

impl RollingFileState {
    fn new(log_dir: PathBuf, max_bytes: u64, retention_days: i64, max_archives: usize) -> Self {
        let today = Local::now().format("%Y-%m-%d").to_string();
        let mut st = Self {
            log_dir,
            max_bytes: max_bytes.max(1024),
            retention_days: retention_days.max(1),
            max_archives: max_archives.max(1),
            current_date: today,
            current_size: 0,
            file: None,
        };
        st.open_or_create_active_file();
        st.prune_old_logs();
        st
    }

    fn active_log_path(&self) -> PathBuf {
        self.log_dir.join(LOG_FILE_NAME)
    }

    fn open_or_create_active_file(&mut self) {
        if fs::create_dir_all(&self.log_dir).is_err() {
            self.file = None;
            return;
        }
        let path = self.active_log_path();
        let existing_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        match OpenOptions::new().create(true).append(true).open(&path) {
            Ok(f) => {
                self.current_size = existing_size;
                self.file = Some(f);
            }
            Err(_) => {
                self.file = None;
            }
        }
    }

    fn rotate_if_needed(&mut self, incoming_len: u64) {
        let today = Local::now().format("%Y-%m-%d").to_string();
        let date_changed = today != self.current_date;
        let size_exceeded = self.current_size > 0
            && self.current_size.saturating_add(incoming_len) > self.max_bytes;

        if !date_changed && !size_exceeded {
            if self.file.is_none() {
                self.open_or_create_active_file();
            }
            return;
        }

        // Tutup handle file aktif sebelum rename
        self.file = None;

        let active_path = self.active_log_path();
        if active_path.exists() && fs::metadata(&active_path).map(|m| m.len()).unwrap_or(0) > 0 {
            let stamp = Local::now().format("%Y%m%d-%H%M%S").to_string();
            let mut archive_path = self.log_dir.join(format!("itms-agent-{}.log", stamp));
            let mut seq = 1u32;
            while archive_path.exists() && seq < 100 {
                archive_path = self
                    .log_dir
                    .join(format!("itms-agent-{}-{}.log", stamp, seq));
                seq += 1;
            }
            let _ = fs::rename(&active_path, &archive_path);
        }

        self.current_date = today;
        self.current_size = 0;
        self.open_or_create_active_file();
        self.prune_old_logs();
    }

    /// Menghapus arsip log rotasi (`itms-agent-*.log`) yang lebih tua dari `retention_days`
    /// atau melebihi batas jumlah `max_archives`.
    fn prune_old_logs(&self) {
        let Ok(entries) = fs::read_dir(&self.log_dir) else {
            return;
        };

        let cutoff = SystemTime::now()
            .checked_sub(Duration::from_secs(
                (self.retention_days.max(1) as u64) * 86_400,
            ))
            .unwrap_or(SystemTime::UNIX_EPOCH);

        let mut archives: Vec<(PathBuf, SystemTime)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            // Hanya sentuh arsip rotasi `itms-agent-*.log` (jangan sentuh file aktif `itms-agent.log`)
            if name == LOG_FILE_NAME
                || !name.starts_with("itms-agent-")
                || !name.ends_with(".log")
            {
                continue;
            }
            let modified = entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            if modified < cutoff {
                let _ = fs::remove_file(&path);
            } else {
                archives.push((path, modified));
            }
        }

        // Batasi jumlah file arsip terbaru sesuai `max_archives`
        if archives.len() > self.max_archives {
            archives.sort_by(|a, b| b.1.cmp(&a.1)); // terbaru di depan
            for (old_path, _) in archives.into_iter().skip(self.max_archives) {
                let _ = fs::remove_file(old_path);
            }
        }
    }

    fn write_bytes(&mut self, buf: &[u8]) {
        self.rotate_if_needed(buf.len() as u64);
        if let Some(ref mut f) = self.file {
            if f.write_all(buf).is_ok() {
                let _ = f.flush();
                self.current_size = self.current_size.saturating_add(buf.len() as u64);
            }
        }
    }
}

/// Writer berbasis `MakeWriter` untuk `tracing-subscriber` yang menulis ke `C:\ProgramData\ITMS\logs\itms-agent.log`
/// dengan rotasi ukuran/harian, flush real-time, serta opsional mirror ke `stdout` pada mode interaktif `run`.
#[derive(Clone)]
pub struct RollingFileWriter {
    state: Arc<Mutex<RollingFileState>>,
    also_stdout: bool,
}

impl RollingFileWriter {
    pub fn new(
        log_dir: PathBuf,
        max_bytes: u64,
        retention_days: i64,
        max_archives: usize,
        also_stdout: bool,
    ) -> Self {
        let state = RollingFileState::new(log_dir, max_bytes, retention_days, max_archives);
        Self {
            state: Arc::new(Mutex::new(state)),
            also_stdout,
        }
    }
}

pub struct RollingLogGuard {
    state: Arc<Mutex<RollingFileState>>,
    also_stdout: bool,
}

impl Write for RollingLogGuard {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.also_stdout {
            let mut out = io::stdout();
            let _ = out.write_all(buf);
            let _ = out.flush();
        }
        if let Ok(mut st) = self.state.lock() {
            st.write_bytes(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.also_stdout {
            let _ = io::stdout().flush();
        }
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for RollingFileWriter {
    type Writer = RollingLogGuard;

    fn make_writer(&'a self) -> Self::Writer {
        RollingLogGuard {
            state: self.state.clone(),
            also_stdout: self.also_stdout,
        }
    }
}

/// Inisialisasi global tracing subscriber:
/// - Menulis log bersih tanpa ANSI (`with_ansi(false)`) ke `C:\ProgramData\ITMS\logs\itms-agent.log`
///   (rotasi maks 5 MB / harian, simpan 5 hari / maks 5 arsip).
/// - Menghormati `[logging] level` dari `agent.toml` (`debug`/`info`/`warn`/`error`).
/// - Jika `also_stdout = true` (mode interaktif `run`), log juga ditulis ke `stdout`.
pub fn init_logging(configured_level: &str, also_stdout: bool) {
    let writer = RollingFileWriter::new(
        PathBuf::from(DEFAULT_LOG_DIR),
        MAX_LOG_FILE_BYTES,
        MAX_LOG_RETENTION_DAYS,
        MAX_ROTATED_FILES,
        also_stdout,
    );
    let filter = build_env_filter(configured_level);
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_ansi(false)
        .with_target(true)
        .with_writer(writer)
        .finish();
    let _ = tracing::subscriber::set_global_default(subscriber);
}

/// Helper opsional untuk mengecek path file log aktif (digunakan dalam diagnostik / test).
#[allow(dead_code)]
pub fn active_log_file_path(log_dir: &Path) -> PathBuf {
    log_dir.join(LOG_FILE_NAME)
}

#[allow(dead_code)]
fn _retention_cutoff_days(days: i64) -> ChronoDuration {
    ChronoDuration::days(days.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_log_level() {
        assert_eq!(normalize_log_level("debug"), "debug");
        assert_eq!(normalize_log_level("DEBUG"), "debug");
        assert_eq!(normalize_log_level("info"), "info");
        assert_eq!(normalize_log_level("warn"), "warn");
        assert_eq!(normalize_log_level("warning"), "warn");
        assert_eq!(normalize_log_level("error"), "error");
        assert_eq!(normalize_log_level("trace"), "trace");
        assert_eq!(normalize_log_level("unknown-level"), "info");
    }

    #[test]
    fn test_rolling_file_writer_creates_rotates_and_prunes() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "itms_rolling_log_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);

        // Gunakan batas kecil 1024 byte dan maks 2 arsip untuk menguji rotasi & pruning cepat
        let writer = RollingFileWriter::new(tmp_dir.clone(), 1024, 5, 2, false);
        let payload = vec![b'A'; 600];

        // Tulis 6x 600 byte -> pasti memicu beberapa rotasi
        for _ in 0..6 {
            let mut guard = writer.make_writer();
            guard.write_all(&payload).unwrap();
            guard.write_all(b"\n").unwrap();
        }

        let active_path = active_log_file_path(&tmp_dir);
        assert!(active_path.exists(), "File aktif itms-agent.log wajib ada");
        let active_len = fs::metadata(&active_path).unwrap().len();
        assert!(active_len > 0 && active_len <= 1024);

        // Pastikan arsip rotasi tidak melebihi batas max_archives (2)
        let rotated_count = fs::read_dir(&tmp_dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_string();
                name.starts_with("itms-agent-") && name.ends_with(".log")
            })
            .count();
        assert!(
            rotated_count >= 1 && rotated_count <= 2,
            "Jumlah arsip rotasi harus 1..=2, ditemukan {}",
            rotated_count
        );

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
