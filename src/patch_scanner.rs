use crate::config::PolicyConfig;
use crate::hardening::CREATE_NO_WINDOW;
use crate::windows_update_policy::{self, WindowsUpdateMode};
use base64::Engine as _;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use tracing::{debug, info, warn};

pub const FULL_BLOCK_STATUS: &str = "Blocked: device is in Full Block freeze mode";

fn deserialize_null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    T: Default + Deserialize<'de>,
    D: Deserializer<'de>,
{
    let opt = Option::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

/// Perintah Patch Management yang dikirim server ITMS melalui `ServerPushResponse.patch_command`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchCommand {
    pub action: String,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub include_drivers: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pub update_uids: Vec<String>,
}

/// Item update tertunda (pending) dari Windows Update Agent (`Microsoft.Update.Session`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingPatchItem {
    pub update_uid: String,
    pub kb_article: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub size_bytes: u64,
    pub release_date: String,
    pub is_driver: bool,
    pub reboot_required: bool,
}

/// Item riwayat update terinstal (installed) dari WUA `QueryHistory` atau fallback `Get-HotFix`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPatchItem {
    pub update_uid: String,
    pub kb_article: String,
    pub title: String,
    pub category: String,
    pub severity: String,
    pub size_bytes: u64,
    pub release_date: String,
    pub is_driver: bool,
}

/// Payload inventaris patch yang dikirim daemon ke `POST /network/api/telemetry/push/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchInventoryPayload {
    pub os_family: String,
    pub reboot_required: bool,
    pub command_status: String,
    pub pending: Vec<PendingPatchItem>,
    pub installed: Vec<InstalledPatchItem>,
}

/// RAII Guard untuk WUMT Temporary Unlock:
/// - Saat dibuat, membuka kunci sementara `wuauserv` bila mode `managed_manual`/`full_block` atau service sedang berhenti.
/// - Saat di-drop (baik sukses, error, maupun early return), WAJIB memanggil `windows_update_policy::apply_windows_update_policy`
///   untuk mengembalikan kebijakan WUMT / Full Block.
struct WuaUnlockGuard {
    policy: PolicyConfig,
    must_relock: bool,
}

impl WuaUnlockGuard {
    fn acquire(policy: &PolicyConfig) -> Self {
        let mode = WindowsUpdateMode::from_config_str(&policy.windows_update_mode);
        let must_relock = matches!(
            mode,
            WindowsUpdateMode::ManagedManual | WindowsUpdateMode::FullBlock
        );

        // Selalu pastikan wuauserv, BITS, dan UsoSvc berstatus Manual (demand)
        // serta wuauserv & BITS aktif (Running, maks tunggu 10 detik) sebelum WUA Search/Install.
        let _ = windows_update_policy::temporary_unlock_for_patch();

        Self {
            policy: policy.clone(),
            must_relock,
        }
    }
}

impl Drop for WuaUnlockGuard {
    fn drop(&mut self) {
        if self.must_relock {
            info!(
                "WUMT Guard: melakukan re-lock Windows Update Policy (mode='{}')...",
                self.policy.windows_update_mode
            );
            windows_update_policy::apply_windows_update_policy(&self.policy);
        }
    }
}

/// Normalisasi artikel KB agar selalu berprefiks `KB` huruf besar (contoh: `"5066791"` -> `"KB5066791"`).
pub fn normalize_kb_article(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(digits) = upper.strip_prefix("KB") {
        let clean_digits: String = digits.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !clean_digits.is_empty() {
            return format!("KB{}", clean_digits);
        }
    }
    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        return format!("KB{}", trimmed);
    }
    upper
}

/// Mengekstrak nomor artikel KB pertama (format `KB\d+`) dari string judul update.
pub fn extract_kb_from_title(title: &str) -> String {
    let bytes = title.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    while i + 2 < len {
        if (bytes[i] == b'K' || bytes[i] == b'k')
            && (bytes[i + 1] == b'B' || bytes[i + 1] == b'b')
            && bytes[i + 2].is_ascii_digit()
        {
            let start = i + 2;
            let mut end = start;
            while end < len && bytes[end].is_ascii_digit() {
                end += 1;
            }
            if end - start >= 4 {
                return format!("KB{}", &title[start..end]);
            }
            i = end;
            continue;
        }
        i += 1;
    }
    String::new()
}

/// Memetakan `MsrcSeverity`, kategori, dan status driver ke nilai kontrak ITMS:
/// `critical` | `important` | `moderate` | `optional` | `driver`.
pub fn map_patch_severity(
    msrc_severity: Option<&str>,
    category: &str,
    is_driver: bool,
) -> String {
    if is_driver || category.to_ascii_lowercase().contains("driver") {
        return "driver".to_string();
    }

    if let Some(raw) = msrc_severity {
        match raw.trim().to_ascii_lowercase().as_str() {
            "critical" => return "critical".to_string(),
            "important" => return "important".to_string(),
            "moderate" => return "moderate".to_string(),
            "low" => return "optional".to_string(),
            _ => {}
        }
    }

    let cat_lower = category.to_ascii_lowercase();
    if cat_lower.contains("critical") {
        "critical".to_string()
    } else if cat_lower.contains("security") {
        "important".to_string()
    } else {
        "optional".to_string()
    }
}

/// Memeriksa guardrail `full_block` sebelum mengeksekusi `INSTALL_PATCHES`.
/// Mengembalikan `Some(PatchInventoryPayload)` dengan status blokir jika mode adalah `full_block`.
pub fn check_install_guardrail(policy: &PolicyConfig) -> Option<PatchInventoryPayload> {
    if WindowsUpdateMode::from_config_str(&policy.windows_update_mode)
        == WindowsUpdateMode::FullBlock
    {
        return Some(PatchInventoryPayload {
            os_family: "windows".to_string(),
            reboot_required: false,
            command_status: FULL_BLOCK_STATUS.to_string(),
            pending: Vec::new(),
            installed: Vec::new(),
        });
    }
    None
}

fn powershell_exe_path() -> PathBuf {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let candidate = PathBuf::from(sysroot)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if candidate.exists() {
            return candidate;
        }
    }
    PathBuf::from("powershell.exe")
}

fn encode_powershell_utf16le(script: &str) -> String {
    let utf16_bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect();
    base64::engine::general_purpose::STANDARD.encode(utf16_bytes)
}

fn run_powershell_encoded(script: &str, envs: &[(&str, &str)]) -> Result<String, String> {
    let encoded = encode_powershell_utf16le(script);
    let mut cmd = Command::new(powershell_exe_path());
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-EncodedCommand",
        &encoded,
    ])
    .creation_flags(CREATE_NO_WINDOW);

    for (k, v) in envs {
        cmd.env(k, v);
    }

    let output = cmd
        .output()
        .map_err(|e| format!("Gagal menjalankan powershell.exe: {}", e))?;

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();

    if !output.status.success() && stdout.is_empty() {
        return Err(format!(
            "PowerShell WUA gagal (exit {:?}): {}",
            output.status.code(),
            stderr
        ));
    }

    if !stderr.is_empty() {
        debug!("PowerShell WUA stderr: {}", stderr);
    }

    Ok(stdout)
}

#[derive(Debug, Deserialize)]
struct RawPendingPatch {
    #[serde(default)]
    update_uid: String,
    #[serde(default)]
    kb_article: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    msrc_severity: Option<String>,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    release_date: String,
    #[serde(default)]
    is_driver: bool,
    #[serde(default)]
    reboot_required: bool,
}

#[derive(Debug, Deserialize)]
struct RawInstalledPatch {
    #[serde(default)]
    update_uid: String,
    #[serde(default)]
    kb_article: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    size_bytes: u64,
    #[serde(default)]
    release_date: String,
    #[serde(default)]
    is_driver: bool,
}

#[derive(Debug, Deserialize)]
struct RawWuaScanOutput {
    #[serde(default)]
    reboot_required: bool,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    pending: Vec<RawPendingPatch>,
    #[serde(default, deserialize_with = "deserialize_null_default")]
    installed: Vec<RawInstalledPatch>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawWuaInstallOutput {
    #[serde(default)]
    matched_count: usize,
    #[serde(default)]
    downloaded_count: usize,
    #[serde(default)]
    succeeded_count: usize,
    #[serde(default)]
    failed_count: usize,
    #[serde(default)]
    result_code: i32,
    #[serde(default)]
    reboot_required: bool,
    #[serde(default)]
    error: Option<String>,
}

fn build_wua_scan_script(include_drivers: bool) -> String {
    let criteria = if include_drivers {
        "IsInstalled=0 and IsHidden=0"
    } else {
        "IsInstalled=0 and IsHidden=0 and Type='Software'"
    };

    format!(
        r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$rebootRequired = $false
try {{
    $sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    $rebootRequired = [bool]$sysInfo.RebootRequired
}} catch {{
    $rebootRequired = $false
}}

$pendingList = New-Object System.Collections.Generic.List[object]
$installedList = New-Object System.Collections.Generic.List[object]
$errMsg = $null

try {{
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()

    try {{
        $searchResult = $searcher.Search("{criteria}")
        foreach ($u in $searchResult.Updates) {{
            $uid = ""
            try {{ $uid = [string]$u.Identity.UpdateID }} catch {{}}
            $kb = ""
            try {{
                if ($u.KBArticleIDs -and $u.KBArticleIDs.Count -gt 0) {{
                    $kb = [string]$u.KBArticleIDs.Item(0)
                }}
            }} catch {{}}
            $cat = "Updates"
            try {{
                if ($u.Categories -and $u.Categories.Count -gt 0) {{
                    $cat = [string]$u.Categories.Item(0).Name
                }}
            }} catch {{}}
            $sev = $null
            try {{
                if ($u.MsrcSeverity) {{ $sev = [string]$u.MsrcSeverity }}
            }} catch {{}}
            $sizeBytes = [int64]0
            try {{
                $rawSize = [int64]$u.MaxDownloadSize
                if ($rawSize -gt 0) {{ $sizeBytes = $rawSize }}
            }} catch {{}}
            $relDate = ""
            try {{
                if ($u.LastDeploymentChangeTime) {{
                    $dt = [datetime]$u.LastDeploymentChangeTime
                    if ($dt.Year -gt 1900) {{ $relDate = $dt.ToString("yyyy-MM-dd") }}
                }}
            }} catch {{}}
            $isDriver = $false
            try {{
                if ([int]$u.Type -eq 2) {{ $isDriver = $true }}
            }} catch {{}}
            if (-not $isDriver -and $cat -match 'Driver') {{ $isDriver = $true }}

            $uReboot = $false
            try {{
                if ($u.RebootRequired) {{ $uReboot = $true }}
                if ($u.InstallationBehavior) {{
                    $rb = [int]$u.InstallationBehavior.RebootBehavior
                    if ($rb -eq 1 -or $rb -eq 2) {{ $uReboot = $true }}
                }}
            }} catch {{}}

            $pendingList.Add([ordered]@{{
                update_uid      = $uid
                kb_article      = $kb
                title           = [string]$u.Title
                category        = $cat
                msrc_severity   = $sev
                size_bytes      = $sizeBytes
                release_date    = $relDate
                is_driver       = $isDriver
                reboot_required = $uReboot
            }})
        }}
    }} catch {{
        $errMsg = "WUA pending search error: " + $_.Exception.Message
    }}

    try {{
        $totalHist = [int]$searcher.GetTotalHistoryCount()
        if ($totalHist -gt 0) {{
            $fetchCount = [Math]::Min($totalHist, 200)
            $history = $searcher.QueryHistory(0, $fetchCount)
            $seen = @{{}}
            foreach ($h in $history) {{
                if ($installedList.Count -ge 80) {{ break }}
                if ([int]$h.ResultCode -ne 2) {{ continue }}
                $title = [string]$h.Title
                if ([string]::IsNullOrWhiteSpace($title)) {{ continue }}
                $uid = ""
                try {{ $uid = [string]$h.UpdateIdentity.UpdateID }} catch {{}}
                $kb = ""
                if ($title -match '(KB\d+)') {{
                    $kb = $Matches[1].ToUpper()
                }}
                $dedupKey = if ($kb) {{ $kb }} elseif ($uid) {{ $uid }} else {{ $title }}
                if ($seen.ContainsKey($dedupKey)) {{ continue }}
                $seen[$dedupKey] = $true

                $relDate = ""
                try {{
                    if ($h.Date) {{
                        $dt = [datetime]$h.Date
                        if ($dt.Year -gt 1900) {{ $relDate = $dt.ToString("yyyy-MM-dd") }}
                    }}
                }} catch {{}}
                $isDrv = ($title -match 'Driver')
                $cat = if ($isDrv) {{ "Drivers" }} elseif ($title -match 'Security') {{ "Security Updates" }} elseif ($title -match 'Defender|Intelligence') {{ "Definition Updates" }} else {{ "Updates" }}
                $finalUid = if ($kb) {{ $kb }} else {{ $uid }}

                $installedList.Add([ordered]@{{
                    update_uid   = $finalUid
                    kb_article   = $kb
                    title        = $title
                    category     = $cat
                    size_bytes   = [int64]0
                    release_date = $relDate
                    is_driver    = $isDrv
                }})
            }}
        }}
    }} catch {{
        # Fallback ke Get-HotFix di bawah jika QueryHistory kosong/gagal
    }}
}} catch {{
    $errMsg = "WUA session error: " + $_.Exception.Message
}}

if ($installedList.Count -eq 0) {{
    try {{
        $hotfixes = Get-HotFix | Sort-Object -Property InstalledOn -Descending | Select-Object -First 80
        foreach ($hf in $hotfixes) {{
            $kb = [string]$hf.HotFixID
            if ([string]::IsNullOrWhiteSpace($kb)) {{ continue }}
            $desc = [string]$hf.Description
            if ([string]::IsNullOrWhiteSpace($desc)) {{ $desc = "Update" }}
            $relDate = ""
            try {{
                if ($hf.InstalledOn) {{
                    $relDate = ([datetime]$hf.InstalledOn).ToString("yyyy-MM-dd")
                }}
            }} catch {{}}
            $cat = if ($desc -match 'Security') {{ "Security Updates" }} else {{ $desc }}
            $installedList.Add([ordered]@{{
                update_uid   = $kb
                kb_article   = $kb
                title        = "$desc ($kb)"
                category     = $cat
                size_bytes   = [int64]0
                release_date = $relDate
                is_driver    = $false
            }})
        }}
    }} catch {{}}
}}

$result = [ordered]@{{
    reboot_required = $rebootRequired
    pending         = [object[]]$pendingList.ToArray()
    installed       = [object[]]$installedList.ToArray()
    error           = $errMsg
}}
$result | ConvertTo-Json -Depth 5 -Compress
"#,
        criteria = criteria
    )
}

fn build_wua_install_script() -> &'static str {
    r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$rawTargets = $env:ITMS_TARGET_UPDATE_UIDS
$targets = @()
if (-not [string]::IsNullOrWhiteSpace($rawTargets)) {
    $parsed = $rawTargets | ConvertFrom-Json
    if ($parsed -is [System.Array]) {
        $targets = $parsed
    } elseif ($parsed) {
        $targets = @($parsed)
    }
}

$targetSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($t in $targets) {
    $trimmed = ([string]$t).Trim()
    if (-not [string]::IsNullOrWhiteSpace($trimmed)) {
        [void]$targetSet.Add($trimmed)
    }
}

$matchedCount = 0
$downloadedCount = 0
$succeededCount = 0
$failedCount = 0
$resultCode = 0
$rebootRequired = $false
$errMsg = $null

try {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()
    $searchResult = $searcher.Search("IsInstalled=0 and IsHidden=0")

    $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $searchResult.Updates) {
        $uid = ""
        try { $uid = ([string]$u.Identity.UpdateID).Trim() } catch {}
        $kbMatch = $false
        try {
            if ($u.KBArticleIDs -and $u.KBArticleIDs.Count -gt 0) {
                for ($i = 0; $i -lt $u.KBArticleIDs.Count; $i++) {
                    $rawKb = ([string]$u.KBArticleIDs.Item($i)).Trim()
                    $normKb = if ($rawKb -match '^KB') { $rawKb } else { "KB$rawKb" }
                    if ($targetSet.Contains($rawKb) -or $targetSet.Contains($normKb)) {
                        $kbMatch = $true
                        break
                    }
                }
            }
        } catch {}

        if (($uid -and $targetSet.Contains($uid)) -or $kbMatch) {
            try {
                if (-not $u.EulaAccepted) {
                    $u.AcceptEula()
                }
            } catch {}
            [void]$toDownload.Add($u)
            $matchedCount++
        }
    }

    if ($toDownload.Count -gt 0) {
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $toDownload
        [void]$downloader.Download()

        $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
        for ($i = 0; $i -lt $toDownload.Count; $i++) {
            $u = $toDownload.Item($i)
            if ($u.IsDownloaded) {
                [void]$toInstall.Add($u)
                $downloadedCount++
            }
        }

        if ($toInstall.Count -gt 0) {
            $installer = $session.CreateUpdateInstaller()
            $installer.Updates = $toInstall
            $installer.IsForced = $false
            $installer.AllowSourcePrompts = $false

            $instResult = $installer.Install()
            $resultCode = [int]$instResult.ResultCode
            $rebootRequired = [bool]$instResult.RebootRequired

            for ($i = 0; $i -lt $toInstall.Count; $i++) {
                $uRes = $instResult.GetUpdateResult($i)
                if ([int]$uRes.ResultCode -eq 2) {
                    $succeededCount++
                } else {
                    $failedCount++
                }
            }
        } else {
            $failedCount = $matchedCount
            $errMsg = "No selected updates finished downloading"
        }
    }
} catch {
    $errMsg = "WUA install error: " + $_.Exception.Message
}

try {
    $sysInfo = New-Object -ComObject Microsoft.Update.SystemInfo
    if ([bool]$sysInfo.RebootRequired) {
        $rebootRequired = $true
    }
} catch {}

$out = [ordered]@{
    matched_count    = $matchedCount
    downloaded_count = $downloadedCount
    succeeded_count  = $succeededCount
    failed_count     = $failedCount
    result_code      = $resultCode
    reboot_required  = $rebootRequired
    error            = $errMsg
}
$out | ConvertTo-Json -Depth 4 -Compress
"#
}

fn convert_raw_scan_to_payload(raw: RawWuaScanOutput) -> PatchInventoryPayload {
    let pending: Vec<PendingPatchItem> = raw
        .pending
        .into_iter()
        .filter(|p| !p.update_uid.trim().is_empty() || !p.title.trim().is_empty())
        .map(|p| {
            let kb = if !p.kb_article.trim().is_empty() {
                normalize_kb_article(&p.kb_article)
            } else {
                extract_kb_from_title(&p.title)
            };
            let category = if p.category.trim().is_empty() {
                if p.is_driver {
                    "Drivers".to_string()
                } else {
                    "Updates".to_string()
                }
            } else {
                p.category.trim().to_string()
            };
            let severity =
                map_patch_severity(p.msrc_severity.as_deref(), &category, p.is_driver);

            PendingPatchItem {
                update_uid: p.update_uid.trim().to_string(),
                kb_article: kb,
                title: p.title.trim().to_string(),
                category,
                severity,
                size_bytes: p.size_bytes,
                release_date: p.release_date.trim().to_string(),
                is_driver: p.is_driver,
                reboot_required: p.reboot_required,
            }
        })
        .collect();

    let installed: Vec<InstalledPatchItem> = raw
        .installed
        .into_iter()
        .filter(|i| !i.title.trim().is_empty() || !i.update_uid.trim().is_empty())
        .map(|i| {
            let kb = if !i.kb_article.trim().is_empty() {
                normalize_kb_article(&i.kb_article)
            } else {
                extract_kb_from_title(&i.title)
            };
            let category = if i.category.trim().is_empty() {
                "Updates".to_string()
            } else {
                i.category.trim().to_string()
            };
            let severity = map_patch_severity(None, &category, i.is_driver);
            let uid = if !i.update_uid.trim().is_empty() {
                i.update_uid.trim().to_string()
            } else {
                kb.clone()
            };

            InstalledPatchItem {
                update_uid: uid,
                kb_article: kb,
                title: i.title.trim().to_string(),
                category,
                severity,
                size_bytes: i.size_bytes,
                release_date: i.release_date.trim().to_string(),
                is_driver: i.is_driver,
            }
        })
        .collect();

    let command_status = if let Some(err) = raw.error.filter(|s| !s.trim().is_empty()) {
        format!(
            "Scan completed with warning ({}): {} pending, {} installed",
            err.trim(),
            pending.len(),
            installed.len()
        )
    } else {
        format!(
            "Scan succeeded: {} pending, {} installed",
            pending.len(),
            installed.len()
        )
    };

    PatchInventoryPayload {
        os_family: "windows".to_string(),
        reboot_required: raw.reboot_required,
        command_status,
        pending,
        installed,
    }
}

fn execute_wua_scan_unlocked(include_drivers: bool) -> PatchInventoryPayload {
    let script = build_wua_scan_script(include_drivers);
    match run_powershell_encoded(&script, &[]) {
        Ok(stdout) => {
            if stdout.is_empty() {
                warn!("WUA scan mengembalikan output kosong.");
                return PatchInventoryPayload {
                    os_family: "windows".to_string(),
                    reboot_required: false,
                    command_status: "Scan failed: empty output from Windows Update Agent"
                        .to_string(),
                    pending: Vec::new(),
                    installed: Vec::new(),
                };
            }
            match serde_json::from_str::<RawWuaScanOutput>(&stdout) {
                Ok(raw) => convert_raw_scan_to_payload(raw),
                Err(e) => {
                    warn!("Gagal parse JSON hasil WUA scan: {} (raw: {})", e, stdout);
                    PatchInventoryPayload {
                        os_family: "windows".to_string(),
                        reboot_required: false,
                        command_status: format!("Scan failed: invalid WUA JSON response ({})", e),
                        pending: Vec::new(),
                        installed: Vec::new(),
                    }
                }
            }
        }
        Err(err) => {
            warn!("Eksekusi WUA scan gagal: {}", err);
            PatchInventoryPayload {
                os_family: "windows".to_string(),
                reboot_required: false,
                command_status: format!("Scan failed: {}", err),
                pending: Vec::new(),
                installed: Vec::new(),
            }
        }
    }
}

/// Menjalankan `SCAN_PATCHES` secara sinkron (dipanggil di dalam `tokio::task::spawn_blocking`)
/// dengan WUMT Temporary Unlock + jaminan re-lock melalui `WuaUnlockGuard`.
pub fn scan_patches(policy: &PolicyConfig, include_drivers: bool) -> PatchInventoryPayload {
    info!(
        "Patch Management: memulai SCAN_PATCHES (include_drivers={}, mode='{}')...",
        include_drivers, policy.windows_update_mode
    );
    let _guard = WuaUnlockGuard::acquire(policy);
    let payload = execute_wua_scan_unlocked(include_drivers);
    info!(
        "Patch Management: SCAN_PATCHES selesai — {}",
        payload.command_status
    );
    payload
}

/// Menjalankan `INSTALL_PATCHES` secara sinkron (dipanggil di dalam `tokio::task::spawn_blocking`):
/// - Menolak aman bila `windows_update_mode == "full_block"`.
/// - Membuka kunci sementara `wuauserv` pada mode `managed_manual` lalu WAJIB re-lock di akhir.
/// - Mengunduh & memasang HANYA `update_uids` terpilih dengan `IsForced = false` dan ZERO forced reboot.
/// - Langsung melakukan refresh `patch_inventory` setelah instalasi selesai.
pub fn install_patches(policy: &PolicyConfig, update_uids: &[String]) -> PatchInventoryPayload {
    // 1. Guardrail Full Block
    if let Some(blocked_payload) = check_install_guardrail(policy) {
        warn!(
            "Patch Management: INSTALL_PATCHES ditolak — {}",
            blocked_payload.command_status
        );
        return blocked_payload;
    }

    // 2. Sanitasi & deduplikasi daftar update_uids
    let mut seen = HashSet::new();
    let cleaned_uids: Vec<String> = update_uids
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && seen.insert(s.to_ascii_lowercase()))
        .collect();

    if cleaned_uids.is_empty() {
        warn!("Patch Management: INSTALL_PATCHES dilewati karena update_uids kosong.");
        return PatchInventoryPayload {
            os_family: "windows".to_string(),
            reboot_required: false,
            command_status: "Install skipped: no update_uids specified".to_string(),
            pending: Vec::new(),
            installed: Vec::new(),
        };
    }

    info!(
        "Patch Management: memulai INSTALL_PATCHES untuk {} update terpilih (mode='{}')...",
        cleaned_uids.len(),
        policy.windows_update_mode
    );

    // 3. Temporary WUMT Unlock (otomatis re-lock via Drop ketika fungsi ini keluar)
    let _guard = WuaUnlockGuard::acquire(policy);

    let targets_json = serde_json::to_string(&cleaned_uids).unwrap_or_else(|_| "[]".to_string());
    let install_script = build_wua_install_script();

    let install_summary = match run_powershell_encoded(
        install_script,
        &[("ITMS_TARGET_UPDATE_UIDS", &targets_json)],
    ) {
        Ok(stdout) => match serde_json::from_str::<RawWuaInstallOutput>(&stdout) {
            Ok(parsed) => Ok(parsed),
            Err(e) => Err(format!("invalid WUA install JSON response ({})", e)),
        },
        Err(e) => Err(e),
    };

    // 4. Refresh inventaris patch setelah instalasi (masih di dalam WuaUnlockGuard)
    let include_drivers_refresh = !policy.block_driver_updates;
    let mut refreshed = execute_wua_scan_unlocked(include_drivers_refresh);

    match install_summary {
        Ok(res) => {
            refreshed.reboot_required = refreshed.reboot_required || res.reboot_required;
            let reboot_suffix = if refreshed.reboot_required {
                " (reboot required)"
            } else {
                ""
            };

            if let Some(err) = res.error.filter(|s| !s.trim().is_empty()) {
                refreshed.command_status = format!(
                    "Install failed: {} (succeeded: {}, failed: {}){}",
                    err.trim(),
                    res.succeeded_count,
                    res.failed_count,
                    reboot_suffix
                );
            } else if res.matched_count == 0 {
                refreshed.command_status =
                    "Install skipped: no matching pending updates found for requested UIDs"
                        .to_string();
            } else if res.failed_count == 0 && (res.result_code == 2 || res.succeeded_count > 0) {
                refreshed.command_status = format!(
                    "Install succeeded: {}/{} installed{}",
                    res.succeeded_count, res.matched_count, reboot_suffix
                );
            } else {
                refreshed.command_status = format!(
                    "Install completed with errors: {} succeeded, {} failed (downloaded {}/{}){}",
                    res.succeeded_count,
                    res.failed_count,
                    res.downloaded_count,
                    res.matched_count,
                    reboot_suffix
                );
            }
        }
        Err(err) => {
            refreshed.command_status = format!("Install failed: {}", err);
        }
    }

    info!(
        "Patch Management: INSTALL_PATCHES selesai — {}",
        refreshed.command_status
    );
    refreshed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_and_extract_kb_article() {
        assert_eq!(normalize_kb_article("5066791"), "KB5066791");
        assert_eq!(normalize_kb_article("kb5066791"), "KB5066791");
        assert_eq!(normalize_kb_article("  KB5048652  "), "KB5048652");
        assert_eq!(normalize_kb_article(""), "");

        assert_eq!(
            extract_kb_from_title("2025-10 Cumulative Update for Windows 10 Version 22H2 (KB5066791)"),
            "KB5066791"
        );
        assert_eq!(
            extract_kb_from_title("Security Update for Microsoft Windows (kb5048652)"),
            "KB5048652"
        );
        assert_eq!(extract_kb_from_title("Intel Display Driver 31.0.101"), "");
    }

    #[test]
    fn test_map_patch_severity() {
        assert_eq!(
            map_patch_severity(Some("Critical"), "Security Updates", false),
            "critical"
        );
        assert_eq!(
            map_patch_severity(Some("Important"), "Security Updates", false),
            "important"
        );
        assert_eq!(
            map_patch_severity(Some("Moderate"), "Updates", false),
            "moderate"
        );
        assert_eq!(
            map_patch_severity(Some("Low"), "Updates", false),
            "optional"
        );
        assert_eq!(
            map_patch_severity(Some("Important"), "Drivers", true),
            "driver"
        );
        assert_eq!(
            map_patch_severity(None, "Drivers", false),
            "driver"
        );
        assert_eq!(
            map_patch_severity(None, "Security Updates", false),
            "important"
        );
        assert_eq!(
            map_patch_severity(None, "Feature Packs", false),
            "optional"
        );
    }

    #[test]
    fn test_full_block_guardrail_blocks_install() {
        let full_block_policy = PolicyConfig {
            windows_update_mode: "full_block".to_string(),
            ..PolicyConfig::default()
        };
        let blocked = check_install_guardrail(&full_block_policy)
            .expect("full_block wajib menolak INSTALL_PATCHES");
        assert_eq!(blocked.os_family, "windows");
        assert!(!blocked.reboot_required);
        assert_eq!(blocked.command_status, FULL_BLOCK_STATUS);
        assert!(blocked.pending.is_empty());
        assert!(blocked.installed.is_empty());

        // Pastikan install_patches juga langsung mengembalikan status blocked tanpa menjalankan WUA
        let direct = install_patches(&full_block_policy, &["guid-1".to_string()]);
        assert_eq!(direct.command_status, FULL_BLOCK_STATUS);

        // Mode managed_manual & default tidak diblokir oleh guardrail
        let manual_policy = PolicyConfig {
            windows_update_mode: "managed_manual".to_string(),
            ..PolicyConfig::default()
        };
        assert!(check_install_guardrail(&manual_policy).is_none());

        let default_policy = PolicyConfig {
            windows_update_mode: "default".to_string(),
            ..PolicyConfig::default()
        };
        assert!(check_install_guardrail(&default_policy).is_none());
    }

    #[test]
    fn test_patch_inventory_payload_serialization() {
        let payload = PatchInventoryPayload {
            os_family: "windows".to_string(),
            reboot_required: true,
            command_status: "Scan succeeded: 1 pending, 1 installed".to_string(),
            pending: vec![PendingPatchItem {
                update_uid: "wua-update-id-guid".to_string(),
                kb_article: "KB5066791".to_string(),
                title: "2025-10 Cumulative Update for Windows 10".to_string(),
                category: "Security Updates".to_string(),
                severity: "critical".to_string(),
                size_bytes: 432013312,
                release_date: "2026-02-17".to_string(),
                is_driver: false,
                reboot_required: true,
            }],
            installed: vec![InstalledPatchItem {
                update_uid: "KB5048652".to_string(),
                kb_article: "KB5048652".to_string(),
                title: "Security Update for Microsoft Windows (KB5048652)".to_string(),
                category: "Security Updates".to_string(),
                severity: "important".to_string(),
                size_bytes: 0,
                release_date: "2026-12-10".to_string(),
                is_driver: false,
            }],
        };

        let val = serde_json::to_value(&payload).expect("serialize PatchInventoryPayload");
        assert_eq!(val["os_family"], "windows");
        assert_eq!(val["reboot_required"], true);
        assert_eq!(val["command_status"], "Scan succeeded: 1 pending, 1 installed");
        assert_eq!(val["pending"][0]["update_uid"], "wua-update-id-guid");
        assert_eq!(val["pending"][0]["kb_article"], "KB5066791");
        assert_eq!(val["pending"][0]["severity"], "critical");
        assert_eq!(val["pending"][0]["size_bytes"], 432013312);
        assert_eq!(val["pending"][0]["reboot_required"], true);
        assert_eq!(val["installed"][0]["update_uid"], "KB5048652");
        assert_eq!(val["installed"][0]["is_driver"], false);
    }

    #[test]
    fn test_convert_raw_wua_scan_output() {
        let raw_json = r#"{
            "reboot_required": false,
            "pending": [
                {
                    "update_uid": "11111111-2222-3333-4444-555555555555",
                    "kb_article": "5066791",
                    "title": "2025-10 Cumulative Update for Windows 10 (KB5066791)",
                    "category": "Security Updates",
                    "msrc_severity": "Critical",
                    "size_bytes": 432013312,
                    "release_date": "2026-02-17",
                    "is_driver": false,
                    "reboot_required": true
                },
                {
                    "update_uid": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                    "kb_article": "",
                    "title": "Intel - Display - 31.0.101.5000",
                    "category": "Drivers",
                    "msrc_severity": null,
                    "size_bytes": 120000000,
                    "release_date": "2026-01-15",
                    "is_driver": true,
                    "reboot_required": false
                }
            ],
            "installed": [
                {
                    "update_uid": "KB5048652",
                    "kb_article": "5048652",
                    "title": "Security Update for Microsoft Windows (KB5048652)",
                    "category": "Security Updates",
                    "size_bytes": 0,
                    "release_date": "2026-12-10",
                    "is_driver": false
                }
            ],
            "error": null
        }"#;

        let raw: RawWuaScanOutput = serde_json::from_str(raw_json).unwrap();
        let payload = convert_raw_scan_to_payload(raw);
        assert_eq!(payload.os_family, "windows");
        assert!(!payload.reboot_required);
        assert_eq!(payload.command_status, "Scan succeeded: 2 pending, 1 installed");
        assert_eq!(payload.pending.len(), 2);
        assert_eq!(payload.pending[0].kb_article, "KB5066791");
        assert_eq!(payload.pending[0].severity, "critical");
        assert!(payload.pending[0].reboot_required);
        assert_eq!(payload.pending[1].severity, "driver");
        assert!(payload.pending[1].is_driver);
        assert_eq!(payload.installed.len(), 1);
        assert_eq!(payload.installed[0].kb_article, "KB5048652");
        assert_eq!(payload.installed[0].severity, "important");
    }
}
