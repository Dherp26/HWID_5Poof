@echo off
title HWID Spoofer USB Setup (PreLoader + HashTool)
echo.
echo  =============================================
echo    HWID Spoofer v8.0 - USB Setup
echo    PreLoader + HashTool (Secure Boot ON)
echo  =============================================
echo.
echo  BEFORE RUNNING THIS SCRIPT:
echo    1. Download PreLoader.efi and HashTool.efi
echo       from Linux Foundation (Microsoft-signed)
echo    2. Place them in this folder
echo    3. Download hwid.efi from GitHub Actions artifacts
echo       (hwid-spoofer-release)
echo    4. Place hwid.efi in this folder
echo.

set /p USBDRIVE="Enter USB drive letter (e.g. E): "

if not exist "%USBDRIVE%:\" (
    echo [ERROR] Drive %USBDRIVE%: not found!
    pause
    exit /b 1
)

echo.
echo [CHECK] Verifying required files...

if not exist "PreLoader.efi" (
    echo [ERROR] PreLoader.efi not found in current folder!
    echo         Download from Linux Foundation
    pause
    exit /b 1
)

if not exist "HashTool.efi" (
    echo [ERROR] HashTool.efi not found in current folder!
    echo         Download from Linux Foundation
    pause
    exit /b 1
)

if not exist "hwid.efi" (
    echo [ERROR] hwid.efi not found in current folder!
    echo         Download from GitHub Actions artifacts
    pause
    exit /b 1
)

echo [OK] All files found
echo.

echo [STEP 1] Creating EFI boot structure...
mkdir "%USBDRIVE%:\EFI\BOOT" 2>nul

echo [STEP 2] Copying PreLoader as BOOTX64.EFI...
copy /Y "PreLoader.efi" "%USBDRIVE%:\EFI\BOOT\BOOTX64.EFI"

echo [STEP 3] Copying hwid.efi as loader.efi...
copy /Y "hwid.efi" "%USBDRIVE%:\EFI\BOOT\loader.efi"

echo [STEP 4] Copying HashTool.efi...
copy /Y "HashTool.efi" "%USBDRIVE%:\EFI\BOOT\HashTool.efi"

echo.
echo  =============================================
echo    USB SETUP COMPLETE
echo  =============================================
echo.
echo    Drive: %USBDRIVE%:\
echo    Structure:
echo      EFI\BOOT\BOOTX64.EFI  = PreLoader (MS-signed)
echo      EFI\BOOT\loader.efi   = HWID Spoofer v8.0
echo      EFI\BOOT\HashTool.efi = Hash enrollment tool
echo.
echo  =============================================
echo    FIRST TIME BOOT (hash enrollment)
echo  =============================================
echo.
echo    1. Reboot, press F12 for boot menu
echo    2. Select USB drive (UEFI mode)
echo    3. PreLoader shows "Failed to start loader"
echo    4. Press OK - HashTool opens
echo    5. Select "Enroll hash"
echo    6. Navigate to loader.efi, select it
echo    7. Confirm - press Y
echo    8. Select "Exit"
echo    9. Reboot, boot from USB again
echo   10. Done! Hash is saved permanently.
echo.
echo  =============================================
echo    EVERY TIME (after hash enrolled)
echo  =============================================
echo.
echo    1. Boot from USB (F12)
echo    2. hwid.efi runs automatically:
echo       - Spoofs SMBIOS (full random, no Lenovo trace)
echo       - Spoofs NIC MAC
echo       - Spoofs Disk Identity
echo       - Arms kernel hooks (disk/NIC/SMBIOS)
echo    3. Windows boots with all HWIDs spoofed
echo    4. Play Valorant
echo.
echo    Secure Boot stays ON the entire time!
echo    No driver needed. No PostBoot needed.
echo    Internal disk NOT modified - unplug USB to
echo    boot normal Windows with original HWIDs.
echo  =============================================
echo.
pause
