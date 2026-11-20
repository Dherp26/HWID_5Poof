@echo off
setlocal
title HWID Spoofer - Comprehensive Install
echo.
echo  =============================================
echo    HWID Spoofer - Comprehensive Install
echo    SMBIOS + MAC + Disk + Machine IDs
echo  =============================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    pause
    exit /b 1
)

:: Check PowerShell script exists
if not exist "%~dp0spoofer.ps1" (
    echo  [ERROR] spoofer.ps1 not found!
    pause
    exit /b 1
)

echo  [STEP 1] Creating install directory...
if not exist "%ProgramData%\HWIDSpoofer" mkdir "%ProgramData%\HWIDSpoofer"

echo  [STEP 2] Copying spoofer files...
copy /Y "%~dp0spoofer.ps1" "%ProgramData%\HWIDSpoofer\spoofer.ps1" >nul
if exist "%~dp0CHECK-HWID.ps1" copy /Y "%~dp0CHECK-HWID.ps1" "%ProgramData%\HWIDSpoofer\CHECK-HWID.ps1" >nul
echo  [DONE] Scripts installed

echo  [STEP 3] Running spoofer for first time...
echo           (backup originals + generate config + apply spoof)
echo.
powershell -ExecutionPolicy Bypass -File "%ProgramData%\HWIDSpoofer\spoofer.ps1"
echo.
echo  [DONE] First run complete

echo  [STEP 4] Registering scheduled task (boot auto-run)...
schtasks /delete /tn "HWIDSpoofer" /f >nul 2>&1
schtasks /create /tn "HWIDSpoofer" /tr "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -File \"%ProgramData%\HWIDSpoofer\spoofer.ps1\"" /sc ONSTART /ru SYSTEM /rl HIGHEST /f >nul
if %errorlevel% equ 0 (
    echo  [DONE] Scheduled task created
) else (
    echo  [WARN] Scheduled task gagal. Coba manual:
    echo         Task Scheduler ^> Create Task ^> Run at startup
)

echo.
echo  [STEP 5] Verifying...
echo.
if exist "%ProgramData%\HWIDSpoofer\config.json" (
    echo  [OK] Config generated
) else (
    echo  [FAIL] Config not found!
)
if exist "%ProgramData%\HWIDSpoofer\smbios_original.bin" (
    echo  [OK] Original SMBIOS backed up
) else (
    echo  [WARN] SMBIOS backup not created
)
if exist "%ProgramData%\HWIDSpoofer\backups.json" (
    echo  [OK] All originals backed up
) else (
    echo  [WARN] Backup file not created
)

schtasks /query /tn "HWIDSpoofer" >nul 2>&1
if %errorlevel% equ 0 (
    echo  [OK] Scheduled task active
) else (
    echo  [FAIL] Scheduled task not found
)

echo.
echo  =============================================
echo    INSTALL COMPLETE
echo  =============================================
echo.
echo    Yang di-spoof:
echo      - SMBIOS Type1/2/3 (System, Board, Chassis)
echo      - UUID
echo      - BIOS registry keys
echo      - NIC MAC address
echo      - Computer Name (CSName)
echo      - Machine GUID
echo      - Hardware Profile GUID
echo      - Windows Product ID
echo      - Windows Install Date
echo      - Volume Serial Numbers (VBR)
echo      - Disk Serial (SCSI registry)
echo.
echo    Tiap boot, spoofer jalan otomatis.
echo    Nilai spoof SAMA tiap boot (dari config).
echo    REBOOT diperlukan untuk volume serial.
echo.
echo    Config : %ProgramData%\HWIDSpoofer\config.json
echo    Log    : %ProgramData%\HWIDSpoofer\spoofer.log
echo    Backup : %ProgramData%\HWIDSpoofer\backups.json
echo.
echo    Untuk cek   : jalankan CHECK-HWID.bat
echo    Untuk reset : hapus config.json, reboot
echo    Untuk hapus : jalankan UNINSTALL.bat
echo  =============================================
echo.
pause
