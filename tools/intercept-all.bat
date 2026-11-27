@echo off
title Full Intercept Suite
color 0B

:: ============================================================
:: FULL INTERCEPT - Jalankan ProcMon + Driver Intercept bersamaan
:: ============================================================

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] HARUS RUN AS ADMINISTRATOR
    pause
    exit /b 1
)

echo ============================================================
echo   FULL INTERCEPT SUITE
echo   ProcMon capture + Driver copy + Service monitor
echo ============================================================
echo.

set WORKDIR=%~dp0intercept-output
set DRVDIR=%~dp0intercepted-drivers
if not exist "%WORKDIR%" mkdir "%WORKDIR%"
if not exist "%DRVDIR%" mkdir "%DRVDIR%"

:: ---- Snapshot BEFORE ----
echo [1/5] Snapshot services SEBELUM spoofer...
sc query type= driver > "%WORKDIR%\services_before.txt" 2>nul
reg export "HKLM\SYSTEM\CurrentControlSet\Services" "%WORKDIR%\services_reg_before.reg" /y >nul 2>&1
echo [OK] Services snapshot saved

:: ---- Snapshot SMBIOS BEFORE ----
echo [2/5] Snapshot HWID SEBELUM spoofer...
(
    echo === SMBIOS ===
    wmic bios get serialnumber,manufacturer,version /format:list
    echo.
    echo === System ===
    wmic csproduct get uuid,identifyingnumber,vendor,name /format:list
    echo.
    echo === Baseboard ===
    wmic baseboard get serialnumber,manufacturer,product /format:list
    echo.
    echo === Disk ===
    wmic diskdrive get serialnumber,model /format:list
    echo.
    echo === NIC ===
    wmic nic where "NetConnectionStatus=2" get MACAddress,Name /format:list
    echo.
    echo === OS ===
    wmic os get serialnumber /format:list
    echo.
    echo === Registry HWID ===
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation" 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate" /v SusClientId 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2>nul
) > "%WORKDIR%\hwid_before.txt" 2>nul
echo [OK] HWID snapshot saved

:: ---- Start driver intercept in background ----
echo [3/5] Starting driver intercept (background)...
start "Driver Intercept" powershell -ExecutionPolicy Bypass -File "%~dp0intercept-driver.ps1"
timeout /t 2 /nobreak >nul
echo [OK] Driver intercept running

:: ---- Start ProcMon ----
echo [4/5] Starting ProcMon...
where Procmon64.exe >nul 2>&1
if %errorlevel% equ 0 (
    set PROCMON=Procmon64.exe
) else if exist "%~dp0Procmon64.exe" (
    set PROCMON=%~dp0Procmon64.exe
) else if exist "C:\Tools\Procmon64.exe" (
    set PROCMON=C:\Tools\Procmon64.exe
) else (
    echo [SKIP] Procmon64.exe tidak ditemukan, skip ProcMon capture
    echo        Download dari sysinternals jika mau capture lengkap
    goto :noprocmon
)

set LOGFILE=%WORKDIR%\procmon_full_%date:~-4%%date:~4,2%%date:~7,2%.PML
start "" "%PROCMON%" /AcceptEula /Quiet /Minimized /BackingFile "%LOGFILE%"
echo [OK] ProcMon capturing to %LOGFILE%

:noprocmon

echo.
echo ============================================================
echo   SEMUA INTERCEPT AKTIF
echo ============================================================
echo.
echo   Sekarang JALANKAN SPOOFER TARGET.
echo   (carbonspoofer, avmremake, dll)
echo.
echo   Setelah spoofer selesai, tekan ENTER di sini.
echo.
echo ============================================================
pause

:: ---- Stop ProcMon ----
echo.
echo [5/5] Stopping captures dan collecting results...
if defined PROCMON (
    "%PROCMON%" /Terminate 2>nul
    timeout /t 2 /nobreak >nul
)

:: ---- Snapshot AFTER ----
echo [*] Snapshot services SESUDAH spoofer...
sc query type= driver > "%WORKDIR%\services_after.txt" 2>nul
reg export "HKLM\SYSTEM\CurrentControlSet\Services" "%WORKDIR%\services_reg_after.reg" /y >nul 2>&1

echo [*] Snapshot HWID SESUDAH spoofer...
(
    echo === SMBIOS ===
    wmic bios get serialnumber,manufacturer,version /format:list
    echo.
    echo === System ===
    wmic csproduct get uuid,identifyingnumber,vendor,name /format:list
    echo.
    echo === Baseboard ===
    wmic baseboard get serialnumber,manufacturer,product /format:list
    echo.
    echo === Disk ===
    wmic diskdrive get serialnumber,model /format:list
    echo.
    echo === NIC ===
    wmic nic where "NetConnectionStatus=2" get MACAddress,Name /format:list
    echo.
    echo === OS ===
    wmic os get serialnumber /format:list
    echo.
    echo === Registry HWID ===
    reg query "HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation" 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate" /v SusClientId 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2>nul
) > "%WORKDIR%\hwid_after.txt" 2>nul

:: ---- DIFF ----
echo.
echo ============================================================
echo   HASIL INTERCEPT
echo ============================================================
echo.

echo --- NEW SERVICES (driver) ---
fc "%WORKDIR%\services_before.txt" "%WORKDIR%\services_after.txt" >nul 2>&1
if %errorlevel% neq 0 (
    echo [CHANGED] Services berubah! Cek diff:
    fc "%WORKDIR%\services_before.txt" "%WORKDIR%\services_after.txt" 2>nul | findstr /i "SERVICE_NAME DISPLAY_NAME"
) else (
    echo [SAME] No new services detected
)
echo.

echo --- HWID CHANGES ---
fc "%WORKDIR%\hwid_before.txt" "%WORKDIR%\hwid_after.txt" >nul 2>&1
if %errorlevel% neq 0 (
    echo [CHANGED] HWID berubah! Lihat detail:
    echo   Before: %WORKDIR%\hwid_before.txt
    echo   After : %WORKDIR%\hwid_after.txt
) else (
    echo [SAME] HWID tidak berubah
)
echo.

echo --- INTERCEPTED DRIVERS ---
dir /b "%DRVDIR%\*.sys" 2>nul
if %errorlevel% neq 0 (
    echo   (tidak ada driver .sys yang ter-intercept)
)
echo.

echo --- ALL OUTPUT ---
echo   ProcMon  : %WORKDIR%\
echo   Drivers  : %DRVDIR%\
echo   HWID diff: compare hwid_before.txt vs hwid_after.txt
echo.
echo   Untuk analisis detail:
echo   powershell -File analyze-procmon.ps1
echo.

pause
