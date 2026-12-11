@echo off
setlocal
echo ==============================================================
echo   ITMS Endpoint Agent Daemon v0.6.1 - Service Uninstaller
echo ==============================================================
echo.

net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Script ini memerlukan hak akses Administrator!
    echo Silakan klik kanan file ini lalu pilih "Run as Administrator".
    echo.
    pause
    exit /b 1
)

echo [INFO] Catatan: Jika Enterprise Tamper Protection (SDDL Lock) sedang aktif,
echo        gunakan 'itms-agent-control.exe' (Authorized Uninstall) atau jalankan
echo        'PsExec -s itms-agents-daemon.exe emergency-unlock' terlebih dahulu.
echo.
echo [INFO] Menghapus Scheduled Task 'ITMSAgentWatchdog' (jika ada)...
schtasks.exe /Delete /TN ITMSAgentWatchdog /F >nul 2>&1

echo [INFO] Menghentikan dan menghapus Windows Service 'ITMSAgentService'...
"%~dp0itms-agents-daemon.exe" stop >nul 2>&1
"%~dp0itms-agents-daemon.exe" uninstall
if %errorLevel% equ 0 (
    echo.
    echo [SUCCESS] Windows Service 'ITMSAgentService' berhasil dicabut/dihapus.
) else (
    echo.
    echo [FAILED] Gagal mencabut service (kemungkinan masih terkunci SDDL Lock).
    echo          Gunakan 'admin-tools\itms-agent-control.exe' dengan Password Admin IT.
)

echo.
pause
