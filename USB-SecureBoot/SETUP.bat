@echo off
title USB SecureBoot Spoofer Setup
echo.
echo  =============================================
echo    HWID Spoofer - Secure Boot ON (shim+MOK)
echo    USB Setup Script
echo  =============================================
echo.
echo  This script copies the EFI spoofer files
echo  to your USB drive with Secure Boot support.
echo.

set /p USBDRIVE="Enter USB drive letter (e.g. E): "

if not exist "%USBDRIVE%:\" (
    echo [ERROR] Drive %USBDRIVE%: not found!
    pause
    exit /b 1
)

echo.
echo [STEP 1] Creating EFI boot structure...
mkdir "%USBDRIVE%:\EFI\BOOT" 2>nul

echo [STEP 2] Copying shim bootloader (Microsoft-signed)...
copy /Y "EFI\BOOT\BOOTX64.EFI" "%USBDRIVE%:\EFI\BOOT\BOOTX64.EFI"

echo [STEP 3] Copying HWID spoofer (MOK-signed)...
copy /Y "EFI\BOOT\grubx64.efi" "%USBDRIVE%:\EFI\BOOT\grubx64.efi"

echo [STEP 4] Copying MokManager...
copy /Y "EFI\BOOT\mmx64.efi" "%USBDRIVE%:\EFI\BOOT\mmx64.efi"

echo [STEP 5] Copying MOK certificate...
copy /Y "MOK.der" "%USBDRIVE%:\MOK.der"

echo.
echo  =============================================
echo    USB SETUP COMPLETE
echo  =============================================
echo.
echo    Drive: %USBDRIVE%:\
echo    Structure:
echo      EFI\BOOT\BOOTX64.EFI  = shim (MS-signed)
echo      EFI\BOOT\grubx64.efi  = HWID spoofer (MOK-signed)
echo      EFI\BOOT\mmx64.efi    = MokManager
echo      MOK.der                = MOK certificate
echo.
echo  =============================================
echo    BOOT INSTRUCTIONS
echo  =============================================
echo.
echo    FIRST TIME (MOK enrollment needed):
echo    1. Reboot Lenovo, press F12 for boot menu
echo    2. Select USB drive (UEFI mode)
echo    3. shim loads, sees unrecognized key
echo    4. MokManager launches automatically
echo    5. Select "Enroll key from disk"
echo    6. Navigate to MOK.der on USB
echo    7. Confirm enrollment, set password if asked
echo    8. Reboot, boot from USB again
echo.
echo    AFTER MOK ENROLLED:
echo    1. Boot from USB (F12)
echo    2. shim verifies MOK key, loads spoofer
echo    3. Spoofer runs, patches SMBIOS/NIC/Disk
echo    4. Chainloads Windows automatically
echo    5. Run PostBoot.exe in Windows
echo    6. Create new Riot account
echo.
echo    Secure Boot stays ON the entire time!
echo  =============================================
echo.
pause
