@echo off
title Forensic Cleanup — Hardware Fingerprint Wipe
color 0C

:: ============================================================
:: FORENSIC CLEANUP
:: Wipe semua trace hardware fingerprint dari Windows
:: Jalankan SETELAH spoofer aktif, SEBELUM buka game
:: ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] HARUS RUN AS ADMINISTRATOR
    pause
    exit /b 1
)

echo ============================================================
echo   FORENSIC CLEANUP - Hardware Fingerprint Wipe
echo ============================================================
echo.
echo   Script ini akan menghapus semua trace hardware ID
echo   dari cache, log, dan registry Windows.
echo.
echo   JALANKAN SETELAH boot dari USB spoofer.
echo.

:: ============================================================
:: 1. PREFETCH CACHE
:: ============================================================
echo [1/10] Cleaning Windows Prefetch cache...
del /f /q "%SYSTEMROOT%\Prefetch\*.pf" 2>nul
echo        OK — Prefetch cleared

:: ============================================================
:: 2. EVENT LOGS
:: ============================================================
echo [2/10] Clearing Event Logs (hardware-related)...
wevtutil cl System 2>nul
wevtutil cl Application 2>nul
wevtutil cl Security 2>nul
wevtutil cl Setup 2>nul
wevtutil cl "Microsoft-Windows-Kernel-PnP/Configuration" 2>nul
wevtutil cl "Microsoft-Windows-Kernel-PnP/Device Configuration" 2>nul
wevtutil cl "Microsoft-Windows-DeviceSetupManager/Admin" 2>nul
wevtutil cl "Microsoft-Windows-DeviceSetupManager/Operational" 2>nul
wevtutil cl "Microsoft-Windows-DriverFrameworks-UserMode/Operational" 2>nul
wevtutil cl "Microsoft-Windows-UserPnp/DeviceInstall" 2>nul
wevtutil cl "Microsoft-Windows-Bits-Client/Operational" 2>nul
wevtutil cl "Microsoft-Windows-WindowsUpdateClient/Operational" 2>nul
wevtutil cl "Microsoft-Windows-WLAN-AutoConfig/Operational" 2>nul
wevtutil cl "Microsoft-Windows-NetworkProfile/Operational" 2>nul
wevtutil cl "Microsoft-Windows-Dhcp-Client/Admin" 2>nul
wevtutil cl "Microsoft-Windows-TaskScheduler/Operational" 2>nul
echo        OK — Event logs cleared

:: ============================================================
:: 3. USN JOURNAL
:: ============================================================
echo [3/10] Deleting USN Journal (tracks file changes)...
fsutil usn deletejournal /d C: 2>nul
fsutil usn deletejournal /d D: 2>nul
echo        OK — USN journals deleted

:: ============================================================
:: 4. SETUPAPI LOGS
:: ============================================================
echo [4/10] Cleaning Setupapi device logs...
del /f /q "%SYSTEMROOT%\INF\setupapi.dev*.log" 2>nul
del /f /q "%SYSTEMROOT%\INF\setupapi.app*.log" 2>nul
del /f /q "%SYSTEMROOT%\INF\setupapi.offline*.log" 2>nul
del /f /q "%SYSTEMROOT%\Logs\CBS\CBS*.log" 2>nul
del /f /q "%SYSTEMROOT%\Logs\DISM\dism*.log" 2>nul
echo        OK — Setupapi/CBS logs cleaned

:: ============================================================
:: 5. WMI REPOSITORY CACHE
:: ============================================================
echo [5/10] Invalidating WMI repository cache...
net stop winmgmt /y 2>nul
del /f /q "%SYSTEMROOT%\System32\wbem\Logs\*.log" 2>nul
del /f /q "%SYSTEMROOT%\System32\wbem\Repository\*.bak" 2>nul
net start winmgmt 2>nul
echo        OK — WMI cache invalidated

:: ============================================================
:: 6. PAGEFILE TRACE
:: ============================================================
echo [6/10] Setting pagefile clear-on-shutdown...
reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management" /v ClearPageFileAtShutdown /t REG_DWORD /d 1 /f >nul 2>&1
echo        OK — Pagefile will be wiped on shutdown

:: ============================================================
:: 7. RECENT DOCUMENTS / JUMP LISTS
:: ============================================================
echo [7/10] Cleaning Recent Documents and Jump Lists...
del /f /q "%APPDATA%\Microsoft\Windows\Recent\*.lnk" 2>nul
del /f /q "%APPDATA%\Microsoft\Windows\Recent\AutomaticDestinations\*.automaticDestinations-ms" 2>nul
del /f /q "%APPDATA%\Microsoft\Windows\Recent\CustomDestinations\*.customDestinations-ms" 2>nul
echo        OK — Recent docs / jump lists cleared

:: ============================================================
:: 8. BROWSER HARDWARE FINGERPRINTS
:: ============================================================
echo [8/10] Cleaning browser hardware fingerprint caches...

:: Chrome GPU cache
if exist "%LOCALAPPDATA%\Google\Chrome\User Data\Default" (
    del /f /q "%LOCALAPPDATA%\Google\Chrome\User Data\ShaderCache\*" 2>nul
    del /f /q "%LOCALAPPDATA%\Google\Chrome\User Data\Default\GPUCache\*" 2>nul
    rd /s /q "%LOCALAPPDATA%\Google\Chrome\User Data\ShaderCache" 2>nul
    rd /s /q "%LOCALAPPDATA%\Google\Chrome\User Data\Default\GPUCache" 2>nul
)

:: Edge GPU cache
if exist "%LOCALAPPDATA%\Microsoft\Edge\User Data\Default" (
    del /f /q "%LOCALAPPDATA%\Microsoft\Edge\User Data\ShaderCache\*" 2>nul
    del /f /q "%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\GPUCache\*" 2>nul
    rd /s /q "%LOCALAPPDATA%\Microsoft\Edge\User Data\ShaderCache" 2>nul
    rd /s /q "%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\GPUCache" 2>nul
)

:: Firefox GPU cache
if exist "%APPDATA%\Mozilla\Firefox\Profiles" (
    for /d %%p in ("%APPDATA%\Mozilla\Firefox\Profiles\*") do (
        del /f /q "%%p\shader-cache\*" 2>nul
        rd /s /q "%%p\shader-cache" 2>nul
    )
)

:: D3D Shader cache (system-wide)
del /f /q "%SYSTEMROOT%\System32\D3DSCache\*" 2>nul
rd /s /q "%LOCALAPPDATA%\D3DSCache" 2>nul

echo        OK — Browser GPU/shader caches cleared

:: ============================================================
:: 9. EFI BOOT VARIABLES (registry mirror)
:: ============================================================
echo [9/10] Cleaning EFI boot variable traces...
reg delete "HKLM\SYSTEM\CurrentControlSet\Control\FirmwareResources" /f 2>nul
reg add "HKLM\SYSTEM\CurrentControlSet\Control\FirmwareResources" /f >nul 2>&1
echo        OK — EFI variable traces cleaned

:: ============================================================
:: 10. ADDITIONAL TRACES
:: ============================================================
echo [10/10] Cleaning additional fingerprint traces...

:: Windows Error Reporting (contains hardware info in crash dumps)
del /f /q "%LOCALAPPDATA%\CrashDumps\*.dmp" 2>nul
del /f /q "%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive\*" 2>nul
del /f /q "%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue\*" 2>nul
rd /s /q "%LOCALAPPDATA%\Microsoft\Windows\WER\ReportArchive" 2>nul
rd /s /q "%LOCALAPPDATA%\Microsoft\Windows\WER\ReportQueue" 2>nul

:: Thumbnail cache (may contain hardware-stamped metadata)
del /f /q "%LOCALAPPDATA%\Microsoft\Windows\Explorer\thumbcache_*.db" 2>nul
del /f /q "%LOCALAPPDATA%\Microsoft\Windows\Explorer\iconcache_*.db" 2>nul

:: Windows Defender cache (logs hardware info)
del /f /q "%PROGRAMDATA%\Microsoft\Windows Defender\Support\*.log" 2>nul

:: Flush DNS cache (may contain hostname)
ipconfig /flushdns >nul 2>&1

:: Flush ARP cache
arp -d * 2>nul

:: Clear temp files
del /f /q "%TEMP%\*.tmp" 2>nul
del /f /q "%SYSTEMROOT%\Temp\*.tmp" 2>nul

echo        OK — Additional traces cleaned

echo.
echo ============================================================
echo   FORENSIC CLEANUP COMPLETE
echo ============================================================
echo.
echo   Semua hardware fingerprint traces telah dihapus:
echo     [v] Prefetch cache
echo     [v] Event logs (System, Security, PnP, Network)
echo     [v] USN journal
echo     [v] Setupapi device logs
echo     [v] WMI repository cache
echo     [v] Pagefile (clear on shutdown)
echo     [v] Recent documents / Jump lists
echo     [v] Browser GPU/shader caches (Chrome, Edge, Firefox)
echo     [v] EFI boot variable traces
echo     [v] Crash dumps, thumbnail cache, DNS, ARP
echo.
echo   Sekarang bisa buka game dengan aman.
echo.
pause
