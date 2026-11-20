@echo off
:: ============================================
:: Install EFI Spoofer to Internal ESP
:: Run as Administrator from USB drive
:: ============================================

echo.
echo   ========================================
echo     EFI HWID Spoofer - ESP Installer
echo   ========================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [FAIL] Run as Administrator!
    pause
    exit /b 1
)

:: Mount ESP
echo [WORK] Mounting ESP to S: ...
mountvol S: /s
if %errorlevel% neq 0 (
    echo [FAIL] Could not mount ESP. Try: mountvol S: /s
    pause
    exit /b 1
)

echo [DONE] ESP mounted at S:
echo.

:: Backup original boot entry
echo [WORK] Backing up current boot config...
bcdedit /export S:\EFI\BCD_backup >nul 2>&1

:: Show current ESP contents
echo [INFO] Current ESP contents:
dir S:\EFI\Boot\ 2>nul
echo.
dir S:\EFI\Microsoft\Boot\ 2>nul
echo.

:: Get USB drive letter (where this script is running from)
set "USBDRIVE=%~d0"
echo [INFO] USB drive: %USBDRIVE%

:: Copy hwid_rt.efi to ESP
echo [WORK] Copying hwid_rt.efi to ESP...
copy /Y "%USBDRIVE%\EFI\BOOT\hwid_rt.efi" "S:\EFI\Boot\hwid_rt.efi"
if %errorlevel% neq 0 (
    echo [FAIL] Could not copy hwid_rt.efi
    mountvol S: /d
    pause
    exit /b 1
)

:: Copy loader.efi to ESP
echo [WORK] Copying loader.efi to ESP...
copy /Y "%USBDRIVE%\EFI\BOOT\loader.efi" "S:\EFI\Boot\loader.efi"
if %errorlevel% neq 0 (
    echo [FAIL] Could not copy loader.efi
    mountvol S: /d
    pause
    exit /b 1
)

echo.
echo [DONE] Files copied to ESP
echo.

:: Create UEFI boot entry for loader
echo [WORK] Creating boot entry...

:: Find ESP partition
for /f "tokens=2 delims==" %%a in ('wmic diskdrive where "MediaType='Fixed hard disk media'" get DeviceID /value 2^>nul ^| find "DeviceID"') do set "DISK=%%a"

:: Add boot entry using bcdedit
:: First create a firmware application entry
bcdedit /create {fwbootmgr} /addlast {bootmgr} >nul 2>&1

:: Create new entry
for /f "tokens=2 delims={}" %%a in ('bcdedit /create /d "HWID Loader" /application osloader 2^>nul') do set "GUID={%%a}"

if defined GUID (
    echo [INFO] Created boot entry: %GUID%
    bcdedit /set %GUID% path \EFI\Boot\loader.efi >nul 2>&1
    bcdedit /set %GUID% device partition=S: >nul 2>&1

    :: Set as first boot option (before Windows)
    bcdedit /set {fwbootmgr} displayorder %GUID% /addfirst >nul 2>&1

    echo [DONE] Boot entry added as first option
) else (
    echo [WARN] Could not create bcdedit entry
    echo [INFO] Manual: bcdedit /create /d "HWID Loader" /application osloader
)

echo.
echo   ========================================
echo     Installation Complete
echo   ========================================
echo.
echo   Files on ESP:
echo     S:\EFI\Boot\loader.efi
echo     S:\EFI\Boot\hwid_rt.efi
echo.
echo   Boot order: HWID Loader -^> Windows
echo.
echo   To remove: run UNINSTALL-ESP.bat
echo   ========================================
echo.

:: Unmount ESP
mountvol S: /d

pause
