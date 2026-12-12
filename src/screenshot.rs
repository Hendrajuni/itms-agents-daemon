use crate::config::ServerConfig;
use crate::updater::resolve_download_url;
use base64::Engine;
use chrono::Utc;
use jpeg_encoder::{ColorType, Encoder};
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC, GetDIBits,
    ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, SRCCOPY,
};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityIdentification, TokenPrimary, TOKEN_ALL_ACCESS,
};
use windows::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSActive, WTSConnectState, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSQueryUserToken, WTSUserName, WTS_CONNECTSTATE_CLASS,
    WTS_CURRENT_SERVER_HANDLE,
};
use windows::Win32::System::StationsAndDesktops::{
    CloseDesktop, GetUserObjectInformationW, OpenInputDesktop, DESKTOP_ACCESS_FLAGS, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CreateProcessAsUserW, GetCurrentProcessId, GetExitCodeProcess, OpenProcess,
    QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    CREATE_NO_WINDOW as WIN32_CREATE_NO_WINDOW, PROCESS_INFORMATION, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_LIMITED_INFORMATION, STARTUPINFOW,
};
use windows::Win32::UI::HiDpi::{
    SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetSystemMetrics, GetWindowTextW, GetWindowThreadProcessId,
    SystemParametersInfoW, SM_CXSCREEN, SM_CYSCREEN, SPI_GETSCREENSAVERRUNNING,
    SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS,
};

const CREATE_NO_WINDOW_FLAG: u32 = 0x08000000;
const MAX_SCREENSHOT_WIDTH: u32 = 1280;
const JPEG_QUALITY: u8 = 70;
const CHILD_TIMEOUT_MS: u32 = 10_000;
const DESKTOP_READOBJECTS_ACCESS: u32 = 0x0001;

/// Kode exit khusus dari child process `--capture-screen` saat layar terkunci / screensaver / blank hitam.
pub const EXIT_CODE_LOCKED_OR_SKIPPED: i32 = 3;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaptureMetadata {
    pub captured_at: String,
    pub windows_username: String,
    pub active_process_name: String,
    pub active_window_title: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScreenshotUploadPayload {
    pub machine_uuid: String,
    pub ip_address: String,
    pub captured_at: String,
    pub windows_username: String,
    pub active_process_name: String,
    pub active_window_title: String,
    pub trigger_type: String,
    pub image_base64: String,
}

/// Menghitung URL endpoint upload screenshot berdasarkan `server.url`.
pub fn resolve_screenshot_upload_url(server_url: &str) -> String {
    resolve_download_url(server_url, "/network/api/telemetry/screenshot/")
}

/// Menentukan path file metadata JSON pendamping untuk path gambar temporer.
pub fn meta_path_for_image(image_path: &Path) -> PathBuf {
    let mut s = image_path.as_os_str().to_os_string();
    s.push(".meta.json");
    PathBuf::from(s)
}

/// Menghitung dimensi target dengan batas lebar maksimum (mempertahankan aspect ratio).
pub fn calculate_target_dimensions(width: u32, height: u32, max_width: u32) -> (u32, u32) {
    if width == 0 || height == 0 || width <= max_width {
        return (width, height);
    }
    let new_h = ((height as u64 * max_width as u64) / width as u64).max(1) as u32;
    (max_width, new_h)
}

/// Resize buffer RGB24 menggunakan interpolasi bilinear (ringan tanpa crate tambahan).
pub fn resize_rgb_bilinear(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h {
        return src.to_vec();
    }
    let mut dst = vec![0u8; (dst_w as usize) * (dst_h as usize) * 3];
    if src_w == 0 || src_h == 0 || dst_w == 0 || dst_h == 0 {
        return dst;
    }

    let x_ratio = if dst_w > 1 {
        (src_w - 1) as f32 / (dst_w - 1) as f32
    } else {
        0.0
    };
    let y_ratio = if dst_h > 1 {
        (src_h - 1) as f32 / (dst_h - 1) as f32
    } else {
        0.0
    };

    for y in 0..dst_h {
        let sy = y as f32 * y_ratio;
        let y0 = sy.floor() as u32;
        let y1 = (y0 + 1).min(src_h - 1);
        let fy = sy - y0 as f32;

        for x in 0..dst_w {
            let sx = x as f32 * x_ratio;
            let x0 = sx.floor() as u32;
            let x1 = (x0 + 1).min(src_w - 1);
            let fx = sx - x0 as f32;

            let idx00 = ((y0 * src_w + x0) * 3) as usize;
            let idx10 = ((y0 * src_w + x1) * 3) as usize;
            let idx01 = ((y1 * src_w + x0) * 3) as usize;
            let idx11 = ((y1 * src_w + x1) * 3) as usize;
            let dst_idx = ((y * dst_w + x) * 3) as usize;

            for c in 0..3 {
                let top = src[idx00 + c] as f32 * (1.0 - fx) + src[idx10 + c] as f32 * fx;
                let bot = src[idx01 + c] as f32 * (1.0 - fx) + src[idx11 + c] as f32 * fx;
                let val = top * (1.0 - fy) + bot * fy;
                dst[dst_idx + c] = val.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
    dst
}

/// Mengecek apakah seluruh piksel sampel bernilai hitam murni (indikasi desktop terkunci / gagal capture).
fn is_frame_all_black(rgb: &[u8], width: u32, height: u32) -> bool {
    if rgb.len() < 3 || width == 0 || height == 0 {
        return true;
    }
    let total_pixels = (width as usize) * (height as usize);
    let step = (total_pixels / 400).max(1);
    let mut i = 0;
    while i < total_pixels {
        let idx = i * 3;
        if rgb[idx] != 0 || rgb[idx + 1] != 0 || rgb[idx + 2] != 0 {
            return false;
        }
        i += step;
    }
    true
}

/// Mengecek apakah screensaver Windows sedang aktif.
fn is_screensaver_running() -> bool {
    unsafe {
        let mut running: i32 = 0;
        let ok = SystemParametersInfoW(
            SPI_GETSCREENSAVERRUNNING,
            0,
            Some(&mut running as *mut i32 as *mut c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        );
        ok.is_ok() && running != 0
    }
}

/// Mengecek apakah input desktop saat ini adalah `"Default"` (bukan `"Winlogon"` / `"Screen-saver"`).
fn is_input_desktop_default() -> bool {
    unsafe {
        let Ok(hdesk) = OpenInputDesktop(
            windows::Win32::System::StationsAndDesktops::DESKTOP_CONTROL_FLAGS(0),
            false,
            DESKTOP_ACCESS_FLAGS(DESKTOP_READOBJECTS_ACCESS),
        ) else {
            return false;
        };

        let mut buf = [0u16; 128];
        let mut needed: u32 = 0;
        let ok = GetUserObjectInformationW(
            HANDLE(hdesk.0),
            UOI_NAME,
            Some(buf.as_mut_ptr() as *mut c_void),
            (buf.len() * 2) as u32,
            Some(&mut needed),
        );
        let _ = CloseDesktop(hdesk);

        if ok.is_err() {
            return false;
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        let name = String::from_utf16_lossy(&buf[..len]);
        name.eq_ignore_ascii_case("Default")
    }
}

/// Mengambil judul window aktif dan nama executable proses foreground.
fn get_active_window_metadata() -> (String, String) {
    unsafe {
        let hwnd: HWND = GetForegroundWindow();
        if hwnd.0.is_null() {
            return (String::new(), String::new());
        }

        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, Some(&mut pid));

        let mut title_buf = [0u16; 512];
        let title_len = GetWindowTextW(hwnd, &mut title_buf);
        let title = if title_len > 0 {
            String::from_utf16_lossy(&title_buf[..title_len as usize])
        } else {
            String::new()
        };

        let mut proc_name = String::new();
        if pid > 0 {
            if let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                let mut path_buf = [0u16; 1024];
                let mut size = path_buf.len() as u32;
                let res = QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_FORMAT(0),
                    PWSTR(path_buf.as_mut_ptr()),
                    &mut size,
                );
                let _ = CloseHandle(handle);
                if res.is_ok() && size > 0 {
                    let full_path = String::from_utf16_lossy(&path_buf[..size as usize]);
                    if let Some(name) = Path::new(&full_path).file_name() {
                        proc_name = name.to_string_lossy().to_lowercase();
                    }
                }
            }
        }

        (proc_name, title)
    }
}

/// Menangkap layar monitor utama via Win32 GDI `BitBlt` dan mengembalikan buffer RGB24 `(rgb, width, height)`.
fn capture_primary_monitor_rgb() -> Result<(Vec<u8>, u32, u32), String> {
    unsafe {
        // Pastikan koordinat fisik akurat pada layar DPI scaling (125% / 150%)
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);

        let width = GetSystemMetrics(SM_CXSCREEN);
        let height = GetSystemMetrics(SM_CYSCREEN);
        if width <= 0 || height <= 0 {
            return Err(format!("Dimensi layar tidak valid ({}x{})", width, height));
        }

        let screen_dc = GetDC(HWND::default());
        if screen_dc.is_invalid() {
            return Err("GetDC(NULL) gagal".to_string());
        }

        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_invalid() {
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("CreateCompatibleDC gagal".to_string());
        }

        let bmp = CreateCompatibleBitmap(screen_dc, width, height);
        if bmp.is_invalid() {
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("CreateCompatibleBitmap gagal".to_string());
        }

        let old_obj = SelectObject(mem_dc, bmp);
        let blt_res = BitBlt(mem_dc, 0, 0, width, height, screen_dc, 0, 0, SRCCOPY);
        if blt_res.is_err() {
            let _ = SelectObject(mem_dc, old_obj);
            let _ = DeleteObject(bmp);
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(HWND::default(), screen_dc);
            return Err("BitBlt gagal menangkap layar".to_string());
        }

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width,
                biHeight: -height, // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [Default::default()],
        };

        let mut bgra = vec![0u8; (width as usize) * (height as usize) * 4];
        let lines = GetDIBits(
            mem_dc,
            bmp,
            0,
            height as u32,
            Some(bgra.as_mut_ptr() as *mut c_void),
            &mut bmi,
            DIB_RGB_COLORS,
        );

        let _ = SelectObject(mem_dc, old_obj);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        let _ = ReleaseDC(HWND::default(), screen_dc);

        if lines == 0 {
            return Err("GetDIBits mengembalikan 0 scanline".to_string());
        }

        let mut rgb = Vec::with_capacity((width as usize) * (height as usize) * 3);
        for px in bgra.chunks_exact(4) {
            rgb.push(px[2]); // R
            rgb.push(px[1]); // G
            rgb.push(px[0]); // B
        }

        Ok((rgb, width as u32, height as u32))
    }
}

/// Mengompresi buffer RGB24 (resize jika lebar > 1280px) ke byte JPEG quality 70.
pub fn compress_rgb_to_jpeg(rgb: &[u8], width: u32, height: u32) -> Result<Vec<u8>, String> {
    let (dst_w, dst_h) = calculate_target_dimensions(width, height, MAX_SCREENSHOT_WIDTH);
    let resized = resize_rgb_bilinear(rgb, width, height, dst_w, dst_h);

    let mut jpeg_buf = Vec::new();
    let encoder = Encoder::new(&mut jpeg_buf, JPEG_QUALITY);
    encoder
        .encode(&resized, dst_w as u16, dst_h as u16, ColorType::Rgb)
        .map_err(|e| format!("Gagal encode JPEG: {}", e))?;

    Ok(jpeg_buf)
}

/// Entrypoint child process: `itms-agents-daemon.exe --capture-screen <temp_image_path>`.
/// Dijalankan di dalam sesi user aktif (via `CreateProcessAsUserW` dari Session 0).
pub fn run_capture_screen_cli(output_image_path: &str) -> i32 {
    // 1. Cek Lock Screen / Screensaver sebelum capture
    if is_screensaver_running() || !is_input_desktop_default() {
        return EXIT_CODE_LOCKED_OR_SKIPPED;
    }

    let (active_proc, active_title) = get_active_window_metadata();
    if active_proc == "lockapp.exe" || active_proc == "logonui.exe" {
        return EXIT_CODE_LOCKED_OR_SKIPPED;
    }

    // 2. Capture layar utama via GDI BitBlt
    let (rgb, width, height) = match capture_primary_monitor_rgb() {
        Ok(data) => data,
        Err(e) => {
            eprintln!("capture_primary_monitor_rgb error: {}", e);
            return 1;
        }
    };

    if is_frame_all_black(&rgb, width, height) {
        return EXIT_CODE_LOCKED_OR_SKIPPED;
    }

    // 3. Resize <= 1280px & kompresi JPEG quality 70
    let jpeg_bytes = match compress_rgb_to_jpeg(&rgb, width, height) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("compress_rgb_to_jpeg error: {}", e);
            return 1;
        }
    };

    let img_path = Path::new(output_image_path);
    if let Some(parent) = img_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Err(e) = fs::write(img_path, &jpeg_bytes) {
        eprintln!("Gagal menulis file screenshot {:?}: {}", img_path, e);
        return 1;
    }

    // 4. Simpan metadata sesi aktif ke file pendamping `.meta.json`
    let meta = CaptureMetadata {
        captured_at: Utc::now().to_rfc3339(),
        windows_username: std::env::var("USERNAME").unwrap_or_default(),
        active_process_name: active_proc,
        active_window_title: active_title,
    };
    let meta_path = meta_path_for_image(img_path);
    if let Ok(meta_json) = serde_json::to_string(&meta) {
        let _ = fs::write(&meta_path, meta_json);
    }

    0
}

// ============================================================================
// SESSION 0 -> ACTIVE CONSOLE USER SESSION ORCHESTRATOR
// ============================================================================

/// Mengambil informasi sesi konsol aktif `(session_id, windows_username)` jika berstatus `WTSActive`.
fn get_active_console_session() -> Option<(u32, String)> {
    unsafe {
        let session_id = WTSGetActiveConsoleSessionId();
        if session_id == 0xFFFF_FFFF {
            return None;
        }

        // Pastikan status sesi adalah WTSActive (bukan Disconnected / Idle)
        let mut state_ptr = PWSTR::null();
        let mut state_bytes: u32 = 0;
        let state_ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSConnectState,
            &mut state_ptr,
            &mut state_bytes,
        );
        if state_ok.is_err() || state_ptr.is_null() {
            return None;
        }
        let connect_state = *(state_ptr.0 as *const WTS_CONNECTSTATE_CLASS);
        WTSFreeMemory(state_ptr.0 as *mut c_void);
        if connect_state != WTSActive {
            return None;
        }

        // Pastikan ada user yang sedang login pada sesi konsol
        let mut user_ptr = PWSTR::null();
        let mut user_bytes: u32 = 0;
        let user_ok = WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            session_id,
            WTSUserName,
            &mut user_ptr,
            &mut user_bytes,
        );
        if user_ok.is_err() || user_ptr.is_null() {
            return None;
        }
        let username = user_ptr.to_string().unwrap_or_default().trim().to_string();
        WTSFreeMemory(user_ptr.0 as *mut c_void);

        if username.is_empty() {
            return None;
        }

        Some((session_id, username))
    }
}

fn current_process_session_id() -> Option<u32> {
    unsafe {
        let mut sid: u32 = 0;
        if ProcessIdToSessionId(GetCurrentProcessId(), &mut sid).is_ok() {
            Some(sid)
        } else {
            None
        }
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// Menyiapkan folder temporer screenshot yang dapat ditulis oleh child process user standar
/// dan dibaca/dihapus oleh `LocalSystem`.
fn prepare_screenshot_temp_paths() -> Result<(PathBuf, PathBuf), String> {
    let program_data =
        std::env::var("PROGRAMDATA").unwrap_or_else(|_| r"C:\ProgramData".to_string());
    let dir = PathBuf::from(program_data)
        .join("ITMS")
        .join("tmp")
        .join("screenshots");
    fs::create_dir_all(&dir)
        .map_err(|e| format!("Gagal membuat folder temp screenshot: {}", e))?;

    // Berikan hak Modify pada Authenticated Users (SID S-1-5-11, independen bahasa OS)
    let dir_str = dir.to_string_lossy().to_string();
    let _ = Command::new("icacls.exe")
        .args([&dir_str, "/grant", "*S-1-5-11:(OI)(CI)(M)"])
        .creation_flags(CREATE_NO_WINDOW_FLAG)
        .output();

    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let img_path = dir.join(format!("shot_{}_{}.jpg", ts, std::process::id()));
    let meta_path = meta_path_for_image(&img_path);
    Ok((img_path, meta_path))
}

/// Meluncurkan child process `itms-agents-daemon.exe --capture-screen <img_path>` di dalam sesi user aktif
/// menggunakan `WTSQueryUserToken` + `CreateProcessAsUserW` (`CREATE_NO_WINDOW`, timeout 10 detik).
fn run_capture_child_in_session(
    session_id: u32,
    exe_path: &Path,
    temp_img_path: &Path,
) -> Result<i32, String> {
    // Jika daemon sedang berjalan di sesi yang sama (mode interactive `run`), spawn langsung
    if current_process_session_id() == Some(session_id) && session_id != 0 {
        let mut child = Command::new(exe_path)
            .args(["--capture-screen", &temp_img_path.to_string_lossy()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW_FLAG)
            .spawn()
            .map_err(|e| format!("Gagal spawn child capture-screen (interactive): {}", e))?;

        let deadline = Instant::now() + Duration::from_millis(CHILD_TIMEOUT_MS as u64);
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status.code().unwrap_or(1)),
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err("Timeout 10 detik menunggu child --capture-screen".to_string());
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                Err(e) => return Err(format!("Error menunggu child --capture-screen: {}", e)),
            }
        }
    }

    // Mode Windows Service (Session 0 -> Active User Session via WTSQueryUserToken + CreateProcessAsUserW)
    unsafe {
        let mut user_token = HANDLE::default();
        WTSQueryUserToken(session_id, &mut user_token).map_err(|e| {
            format!(
                "WTSQueryUserToken(session={}) gagal (pastikan berjalan sebagai LocalSystem): {}",
                session_id, e
            )
        })?;

        let mut primary_token = HANDLE::default();
        let dup_res = DuplicateTokenEx(
            user_token,
            TOKEN_ALL_ACCESS,
            None,
            SecurityIdentification,
            TokenPrimary,
            &mut primary_token,
        );
        let _ = CloseHandle(user_token);
        if let Err(e) = dup_res {
            return Err(format!("DuplicateTokenEx gagal: {}", e));
        }

        let cmd_str = format!(
            "\"{}\" --capture-screen \"{}\"",
            exe_path.to_string_lossy(),
            temp_img_path.to_string_lossy()
        );
        let mut cmd_wide = to_wide_null(&cmd_str);
        let mut desktop_wide = to_wide_null(r"winsta0\default");

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = PWSTR(desktop_wide.as_mut_ptr());

        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let create_res = CreateProcessAsUserW(
            primary_token,
            PCWSTR::null(),
            PWSTR(cmd_wide.as_mut_ptr()),
            None,
            None,
            false,
            WIN32_CREATE_NO_WINDOW,
            None,
            PCWSTR::null(),
            &si,
            &mut pi,
        );
        let _ = CloseHandle(primary_token);

        if let Err(e) = create_res {
            return Err(format!("CreateProcessAsUserW gagal: {}", e));
        }

        let wait_res = WaitForSingleObject(pi.hProcess, CHILD_TIMEOUT_MS);
        let exit_code = if wait_res == WAIT_OBJECT_0 {
            let mut code: u32 = 1;
            let _ = GetExitCodeProcess(pi.hProcess, &mut code);
            code as i32
        } else if wait_res == WAIT_TIMEOUT {
            let _ = TerminateProcess(pi.hProcess, 1);
            let _ = CloseHandle(pi.hThread);
            let _ = CloseHandle(pi.hProcess);
            return Err("Timeout 10 detik menunggu child --capture-screen di sesi user".to_string());
        } else {
            1
        };

        let _ = CloseHandle(pi.hThread);
        let _ = CloseHandle(pi.hProcess);
        Ok(exit_code)
    }
}

/// Menjalankan orkestrasi On-Demand Desktop Forensic Screenshot (`CAPTURE_SCREENSHOT`):
/// 1. Deteksi sesi konsol aktif (`WTSGetActiveConsoleSessionId`).
/// 2. Jalankan child process kilat `--capture-screen` pada sesi user aktif.
/// 3. Baca hasil JPEG & metadata, hapus file temporer, lalu unggah ke `POST /network/api/telemetry/screenshot/`.
pub async fn capture_and_upload_screenshot(
    server_cfg: ServerConfig,
    machine_uuid: String,
    ip_address: String,
) {
    let capture_task = tokio::task::spawn_blocking(move || -> Result<Option<(Vec<u8>, CaptureMetadata)>, String> {
        let Some((session_id, wts_username)) = get_active_console_session() else {
            info!("CAPTURE_SCREENSHOT dilewati: tidak ada sesi user konsol yang aktif (Lock Screen / belum login).");
            return Ok(None);
        };

        let exe_path = std::env::current_exe()
            .map_err(|e| format!("Gagal mendapatkan path executable daemon: {}", e))?;
        let (img_path, meta_path) = prepare_screenshot_temp_paths()?;

        let exit_code = run_capture_child_in_session(session_id, &exe_path, &img_path);

        let result = match exit_code {
            Ok(0) => {
                let jpeg_bytes = fs::read(&img_path)
                    .map_err(|e| format!("Gagal membaca file hasil screenshot: {}", e))?;
                let mut meta = fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|s| serde_json::from_str::<CaptureMetadata>(&s).ok())
                    .unwrap_or_else(|| CaptureMetadata {
                        captured_at: Utc::now().to_rfc3339(),
                        windows_username: wts_username.clone(),
                        active_process_name: String::new(),
                        active_window_title: String::new(),
                    });

                // Pastikan username akurat dari WTS session (karena CreateProcessAsUserW tanpa env block bisa mewarisi SYSTEM)
                if !wts_username.is_empty() {
                    meta.windows_username = wts_username;
                }
                if meta.captured_at.is_empty() {
                    meta.captured_at = Utc::now().to_rfc3339();
                }

                Ok(Some((jpeg_bytes, meta)))
            }
            Ok(code) if code == EXIT_CODE_LOCKED_OR_SKIPPED => {
                info!("CAPTURE_SCREENSHOT dilewati: desktop terkunci / screensaver / layar kosong (tidak mengunggah gambar hitam).");
                Ok(None)
            }
            Ok(code) => Err(format!(
                "Child process --capture-screen keluar dengan kode {}",
                code
            )),
            Err(e) => Err(e),
        };

        // Selalu bersihkan file temporer setelah dibaca
        let _ = fs::remove_file(&img_path);
        let _ = fs::remove_file(&meta_path);

        result
    })
    .await;

    let (jpeg_bytes, meta) = match capture_task {
        Ok(Ok(Some(data))) => data,
        Ok(Ok(None)) => return,
        Ok(Err(e)) => {
            warn!("CAPTURE_SCREENSHOT gagal pada tahap capture: {}", e);
            return;
        }
        Err(e) => {
            warn!("CAPTURE_SCREENSHOT task join error: {}", e);
            return;
        }
    };

    let size_kb = jpeg_bytes.len() / 1024;
    let image_base64 = base64::engine::general_purpose::STANDARD.encode(&jpeg_bytes);

    let payload = ScreenshotUploadPayload {
        machine_uuid: machine_uuid.clone(),
        ip_address,
        captured_at: meta.captured_at,
        windows_username: meta.windows_username.clone(),
        active_process_name: meta.active_process_name.clone(),
        active_window_title: meta.active_window_title,
        trigger_type: "ON_DEMAND".to_string(),
        image_base64,
    };

    let upload_url = resolve_screenshot_upload_url(&server_cfg.url);
    debug!(
        "Mengunggah screenshot forensik ({} KB) ke {}...",
        size_kb, upload_url
    );

    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("Gagal membangun HTTP client upload screenshot: {}", e);
            return;
        }
    };

    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(key_val) = HeaderValue::from_str(&server_cfg.agent_key) {
        headers.insert("X-Agent-Key", key_val.clone());
        headers.insert("X-ITMS-Agent-Key", key_val);
    }
    if let Ok(uuid_val) = HeaderValue::from_str(&machine_uuid) {
        headers.insert("X-Machine-UUID", uuid_val);
    }

    match client
        .post(&upload_url)
        .headers(headers)
        .json(&payload)
        .send()
        .await
    {
        Ok(res) => {
            let status = res.status();
            if status.is_success() {
                info!(
                    "CAPTURE_SCREENSHOT sukses diunggah (HTTP {}, {} KB, user={}, app={}).",
                    status.as_u16(),
                    size_kb,
                    meta.windows_username,
                    meta.active_process_name
                );
            } else if status.as_u16() == 403 {
                info!(
                    "CAPTURE_SCREENSHOT ditolak oleh Privacy Guard server (HTTP 403). Melewati tanpa retry."
                );
            } else {
                let body = res.text().await.unwrap_or_default();
                warn!(
                    "Upload CAPTURE_SCREENSHOT gagal (HTTP {}): {}",
                    status.as_u16(),
                    body
                );
            }
        }
        Err(e) => {
            warn!("Gagal menghubungi endpoint upload screenshot {}: {}", upload_url, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_screenshot_upload_url() {
        assert_eq!(
            resolve_screenshot_upload_url("https://itms.domain.com/network/api/telemetry/push/"),
            "https://itms.domain.com/network/api/telemetry/screenshot/"
        );
        assert_eq!(
            resolve_screenshot_upload_url("http://192.168.1.10:8000/network/api/telemetry/push/"),
            "http://192.168.1.10:8000/network/api/telemetry/screenshot/"
        );
    }

    #[test]
    fn test_calculate_target_dimensions_preserves_aspect_ratio() {
        assert_eq!(calculate_target_dimensions(1920, 1080, 1280), (1280, 720));
        assert_eq!(calculate_target_dimensions(2560, 1440, 1280), (1280, 720));
        assert_eq!(calculate_target_dimensions(1280, 720, 1280), (1280, 720));
        assert_eq!(calculate_target_dimensions(1024, 768, 1280), (1024, 768));
    }

    #[test]
    fn test_compress_rgb_to_jpeg_and_black_frame_detection() {
        let black = vec![0u8; 64 * 64 * 3];
        assert!(is_frame_all_black(&black, 64, 64));

        // Buat gambar gradien sintetis 1920x1080 (lebih lebar dari 1280px)
        let w = 1920u32;
        let h = 1080u32;
        let mut rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        for y in 0..h {
            for x in 0..w {
                let idx = ((y * w + x) * 3) as usize;
                rgb[idx] = (x % 256) as u8;
                rgb[idx + 1] = (y % 256) as u8;
                rgb[idx + 2] = 128;
            }
        }
        assert!(!is_frame_all_black(&rgb, w, h));

        let jpeg = compress_rgb_to_jpeg(&rgb, w, h).expect("kompresi JPEG harus sukses");
        // Verifikasi magic bytes JPEG (SOI: 0xFF 0xD8, EOI: 0xFF 0xD9)
        assert!(jpeg.len() > 100);
        assert_eq!(jpeg[0], 0xFF);
        assert_eq!(jpeg[1], 0xD8);
        assert_eq!(jpeg[jpeg.len() - 2], 0xFF);
        assert_eq!(jpeg[jpeg.len() - 1], 0xD9);
    }

    #[test]
    fn test_screenshot_upload_payload_serialization() {
        let payload = ScreenshotUploadPayload {
            machine_uuid: "uuid-123".to_string(),
            ip_address: "192.168.10.50".to_string(),
            captured_at: "2026-12-12T04:00:00Z".to_string(),
            windows_username: "budi.staff".to_string(),
            active_process_name: "chrome.exe".to_string(),
            active_window_title: "Judul Tab Aktif".to_string(),
            trigger_type: "ON_DEMAND".to_string(),
            image_base64: "AAAA".to_string(),
        };
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.contains("\"trigger_type\":\"ON_DEMAND\""));
        assert!(json.contains("\"windows_username\":\"budi.staff\""));
        assert!(json.contains("\"image_base64\":\"AAAA\""));
    }
}
