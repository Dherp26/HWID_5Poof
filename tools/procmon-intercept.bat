@echo off
title ProcMon Intercept - Spoofer Analysis
color 0A

:: ============================================================
:: PROCMON INTERCEPT SCRIPT
:: Capture semua aktivitas spoofer: file, registry, process, network
:: Jalankan SEBELUM menjalankan spoofer target
:: ============================================================

set WORKDIR=%~dp0intercept-output
set TIMESTAMP=%date:~-4%%date:~4,2%%date:~7,2%_%time:~0,2%%time:~3,2%
set TIMESTAMP=%TIMESTAMP: =0%
set LOGFILE=%WORKDIR%\procmon_%TIMESTAMP%.PML
set CSVFILE=%WORKDIR%\procmon_%TIMESTAMP%.csv
set FILTERFILE=%WORKDIR%\spoofer-filter.PMC

if not exist "%WORKDIR%" mkdir "%WORKDIR%"

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] HARUS RUN AS ADMINISTRATOR
    echo     Klik kanan ^> Run as administrator
    pause
    exit /b 1
)

:: Check Procmon exists
where Procmon64.exe >nul 2>&1
if %errorlevel% neq 0 (
    if exist "C:\Tools\Procmon64.exe" (
        set PROCMON=C:\Tools\Procmon64.exe
    ) else if exist "%~dp0Procmon64.exe" (
        set PROCMON=%~dp0Procmon64.exe
    ) else if exist "%USERPROFILE%\Desktop\Procmon64.exe" (
        set PROCMON=%USERPROFILE%\Desktop\Procmon64.exe
    ) else (
        echo [!] Procmon64.exe tidak ditemukan!
        echo     Download dari: https://learn.microsoft.com/en-us/sysinternals/downloads/procmon
        echo     Taruh di folder ini atau C:\Tools\
        pause
        exit /b 1
    )
) else (
    set PROCMON=Procmon64.exe
)

echo ============================================================
echo   PROCMON INTERCEPT - Spoofer Activity Capture
echo ============================================================
echo.
echo [*] Output dir : %WORKDIR%
echo [*] Log file   : %LOGFILE%
echo [*] Procmon    : %PROCMON%
echo.

:: ============================================================
:: STEP 1: Create filter config (focus on spoofer-related activity)
:: ============================================================
echo [*] Membuat filter configuration...

:: Generate PMC filter XML
(
echo ^<?xml version="1.0" encoding="UTF-8"?^>
echo ^<procmon^>
echo   ^<DestructiveFilter^>0^</DestructiveFilter^>
echo   ^<FilterRules^>
echo     ^<!-- INCLUDE: Driver loading --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>.sys^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: sc.exe (service control) --^>
echo     ^<FilterRule^>
echo       ^<Column^>Process Name^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>sc.exe^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Service registry --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>SYSTEM\CurrentControlSet\Services^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: SMBIOS/BIOS registry --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>SystemInformation^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Hardware IDs --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>HardwareConfig^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Disk/Volume --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>\Disk^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Network adapters --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>NetworkAddress^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: EFI variables --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>EFI^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: SecureBoot --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>SecureBoot^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: TPM --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>TPM^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Temp folder (driver drop location) --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>\Temp\^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: AppData (another common drop) --^>
echo     ^<FilterRule^>
echo       ^<Column^>Path^</Column^>
echo       ^<Relation^>contains^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>\AppData\^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: DeviceIoControl --^>
echo     ^<FilterRule^>
echo       ^<Column^>Operation^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>DeviceIoControl^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Process Create --^>
echo     ^<FilterRule^>
echo       ^<Column^>Operation^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>Process Create^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Thread Create --^>
echo     ^<FilterRule^>
echo       ^<Column^>Operation^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>Thread Create^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- INCLUDE: Load Image (DLL/driver loading) --^>
echo     ^<FilterRule^>
echo       ^<Column^>Operation^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>include^</Action^>
echo       ^<Value^>Load Image^</Value^>
echo     ^</FilterRule^>
echo     ^<!-- EXCLUDE: noise --^>
echo     ^<FilterRule^>
echo       ^<Column^>Process Name^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>exclude^</Action^>
echo       ^<Value^>System^</Value^>
echo     ^</FilterRule^>
echo     ^<FilterRule^>
echo       ^<Column^>Process Name^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>exclude^</Action^>
echo       ^<Value^>svchost.exe^</Value^>
echo     ^</FilterRule^>
echo     ^<FilterRule^>
echo       ^<Column^>Process Name^</Column^>
echo       ^<Relation^>is^</Relation^>
echo       ^<Action^>exclude^</Action^>
echo       ^<Value^>explorer.exe^</Value^>
echo     ^</FilterRule^>
echo   ^</FilterRules^>
echo ^</procmon^>
) > "%FILTERFILE%"

echo [OK] Filter saved: %FILTERFILE%
echo.

:: ============================================================
:: STEP 2: Start ProcMon in background capture mode
:: ============================================================
echo [*] Starting ProcMon capture (background, no GUI)...
echo.

:: /Quiet = no GUI, /Minimized = tray, /BackingFile = save to file
:: /LoadConfig = apply filters, /AcceptEula = skip dialog
start "" "%PROCMON%" /AcceptEula /Quiet /Minimized /BackingFile "%LOGFILE%" /LoadConfig "%FILTERFILE%"

timeout /t 3 /nobreak >nul

echo ============================================================
echo   PROCMON SEDANG BERJALAN (background capture)
echo ============================================================
echo.
echo   Log file: %LOGFILE%
echo.
echo   SEKARANG:
echo   1. Jalankan spoofer target (carbonspoofer, avmremake, dll)
echo   2. Tunggu spoofer selesai
echo   3. Tekan ENTER di sini untuk STOP capture
echo.
echo ============================================================
pause

:: ============================================================
:: STEP 3: Stop ProcMon and export
:: ============================================================
echo.
echo [*] Stopping ProcMon...
"%PROCMON%" /Terminate

timeout /t 2 /nobreak >nul

echo [*] Exporting ke CSV untuk analisis...
"%PROCMON%" /AcceptEula /OpenLog "%LOGFILE%" /SaveAs "%CSVFILE%" /SaveApplyFilter

timeout /t 5 /nobreak >nul
"%PROCMON%" /Terminate 2>nul

echo.
echo ============================================================
echo   CAPTURE SELESAI
echo ============================================================
echo.
echo   PML (raw)  : %LOGFILE%
echo   CSV (parse): %CSVFILE%
echo.
echo   Cara analisis:
echo   - Buka PML di ProcMon untuk GUI browse
echo   - Atau jalankan: analyze-procmon.ps1
echo.

:: ============================================================
:: STEP 4: Quick auto-analysis
:: ============================================================
echo [*] Quick analysis dari CSV...
echo.

if exist "%CSVFILE%" (
    echo --- SERVICE CREATION (sc create) ---
    findstr /i "sc.exe" "%CSVFILE%" 2>nul | findstr /i "RegSetValue" 2>nul
    echo.
    echo --- DRIVER FILES (.sys) ---
    findstr /i "\.sys" "%CSVFILE%" 2>nul | findstr /i "CreateFile WriteFile" 2>nul
    echo.
    echo --- REGISTRY: Services ---
    findstr /i "Services\\" "%CSVFILE%" 2>nul | findstr /i "RegSetValue" 2>nul | head 2>nul
    echo.
    echo --- PROCESS CREATE ---
    findstr /i "Process Create" "%CSVFILE%" 2>nul
    echo.
) else (
    echo [!] CSV belum ready, buka PML manual di ProcMon
)

echo.
echo [DONE] Semua output di: %WORKDIR%
pause
