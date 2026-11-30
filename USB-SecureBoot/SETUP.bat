@echo off
title HWID Spoofer USB Setup v10.0 (PreLoader + Runtime Driver)
echo.
echo  =============================================
echo    HWID Spoofer v10.0 - USB Setup
echo    PreLoader + Runtime Driver Architecture
echo  =============================================
echo.

set /p USBDRIVE="Enter USB drive letter (e.g. E): "

if not exist "%USBDRIVE%:\" (
    echo [ERROR] Drive %USBDRIVE%: not found!
    pause
    exit /b 1
)

echo.
echo [CHECK] Verifying required files...

set "MISSING=0"
if not exist "PreLoader.efi"  (echo [MISS] PreLoader.efi & set "MISSING=1")
if not exist "HashTool.efi"   (echo [MISS] HashTool.efi & set "MISSING=1")
if not exist "loader.efi"     (echo [MISS] loader.efi & set "MISSING=1")
if not exist "hwid_rt.efi"    (echo [MISS] hwid_rt.efi & set "MISSING=1")

if "%MISSING%"=="1" (
    echo [ERROR] Missing files above. All must be in this folder.
    pause
    exit /b 1
)

echo [OK] All required files found
if exist "hwid_spoofer.sys" (echo [OK] hwid_spoofer.sys found ^(kernel driver^)) else (echo [INFO] hwid_spoofer.sys not found ^(optional^))
echo.

echo [STEP 1] Creating EFI boot structure...
mkdir "%USBDRIVE%:\EFI\BOOT" 2>nul

echo [STEP 2] Copying PreLoader as BOOTX64.EFI...
copy /Y "PreLoader.efi" "%USBDRIVE%:\EFI\BOOT\BOOTX64.EFI"

echo [STEP 3] Copying loader.efi...
copy /Y "loader.efi" "%USBDRIVE%:\EFI\BOOT\loader.efi"

echo [STEP 4] Copying hwid_rt.efi (runtime driver)...
copy /Y "hwid_rt.efi" "%USBDRIVE%:\EFI\BOOT\hwid_rt.efi"

echo [STEP 5] Copying HashTool.efi...
copy /Y "HashTool.efi" "%USBDRIVE%:\EFI\BOOT\HashTool.efi"

if exist "hwid_spoofer.sys" (
    echo [STEP 6] Copying hwid_spoofer.sys (kernel driver)...
    copy /Y "hwid_spoofer.sys" "%USBDRIVE%:\EFI\BOOT\hwid_spoofer.sys"
)

echo.
echo  =============================================
echo    USB SETUP COMPLETE
echo  =============================================
echo.
echo    Drive: %USBDRIVE%:\
echo    Structure:
echo      EFI\BOOT\BOOTX64.EFI      = PreLoader (MS-signed)
echo      EFI\BOOT\loader.efi       = Boot loader (chains hwid_rt + Windows)
echo      EFI\BOOT\hwid_rt.efi      = EFI runtime driver (all spoofing)
echo      EFI\BOOT\hwid_spoofer.sys = Kernel driver (auto-injected)
echo      EFI\BOOT\HashTool.efi     = Hash enrollment tool
echo.
echo  =============================================
echo    FIRST TIME BOOT (hash enrollment)
echo  =============================================
echo.
echo    1. Reboot, press F12 for boot menu
echo    2. Select USB drive (UEFI mode)
echo    3. PreLoader shows "Failed to start loader"
echo    4. Press OK - HashTool opens
echo    5. Select "Enroll hash" then navigate to loader.efi
echo    6. Confirm with Y, then "Exit"
echo    7. Reboot, boot from USB again
echo    8. Done! Hash is saved permanently.
echo.
echo  =============================================
echo    EVERY TIME (after hash enrolled)
echo  =============================================
echo.
echo    1. Boot from USB (F12)
echo    2. EFI runtime driver runs automatically:
echo       - SMBIOS serials randomized (LENOVO kept)
echo       - NIC MAC spoofed
echo       - Secure Boot = ON (hooked)
echo       - TPM protocol hooked + log frozen
echo       - WBCL hijacked
echo       - DSE disabled (CI.dll patched in memory)
echo       - Kernel hooks armed (disk/NIC dispatch)
echo       - hwid_spoofer.sys manual-mapped into kernel
echo    3. Windows boots with all HWIDs spoofed
echo    4. Play Valorant
echo.
echo    Secure Boot stays ON the entire time!
echo    Internal disk NOT modified.
echo    Unplug USB = boot normal Windows.
echo  =============================================
echo.
pause
