@echo off
title AMIDEFI USB Setup
echo.
echo  ========================================
echo    AMIDEFI USB Drive Setup
echo    Prepares USB for firmware SMBIOS spoof
echo  ========================================
echo.
echo  REQUIREMENTS:
echo    1. USB drive (FAT32 formatted)
echo    2. AMIDEEFIx64.efi (download from AMI or BIOS modding forums)
echo    3. Python 3 installed
echo.
echo  This script will:
echo    - Generate randomized Startup.nsh
echo    - Copy EFI shell + Startup.nsh to USB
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

echo [STEP 2] Checking for EFI shell (BOOTX64.EFI)...
if exist "EFI\BOOT\BOOTX64.EFI" (
    copy /Y "EFI\BOOT\BOOTX64.EFI" "%USBDRIVE%:\EFI\BOOT\BOOTX64.EFI"
    echo [DONE] EFI shell copied
) else (
    echo [WARN] EFI\BOOT\BOOTX64.EFI not found in current directory
    echo [WARN] Copy it manually from n1ctm04w.zip
)

echo [STEP 3] Checking for AMIDEEFIx64.efi...
if exist "AMIDEEFIx64.efi" (
    copy /Y "AMIDEEFIx64.efi" "%USBDRIVE%:\AMIDEEFIx64.efi"
    echo [DONE] AMIDEEFIx64.efi copied
) else (
    echo [WARN] AMIDEEFIx64.efi not found!
    echo [WARN] Download it and place in this folder, or copy manually to USB root
)

echo [STEP 4] Generating randomized Startup.nsh...
python generate_startup.py "%USBDRIVE%:\Startup.nsh"
if %errorlevel% neq 0 (
    echo [ERROR] Python generation failed
    echo [INFO]  Run: python generate_startup.py
    echo [INFO]  Then copy Startup.nsh to USB root manually
)

echo.
echo  ========================================
echo    USB SETUP COMPLETE
echo  ========================================
echo    Drive: %USBDRIVE%:\
echo.
echo    Contents should be:
echo      %USBDRIVE%:\EFI\BOOT\BOOTX64.EFI  (EFI shell)
echo      %USBDRIVE%:\AMIDEEFIx64.efi        (AMI SMBIOS tool)
echo      %USBDRIVE%:\Startup.nsh             (auto-run script)
echo  ========================================
echo.
echo  NEXT STEPS:
echo    1. Run u1-tool (U1.exe) to unlock BIOS write protection
echo    2. Reboot, enter BIOS (F2)
echo    3. Turn OFF Secure Boot temporarily
echo    4. Boot from USB (F12 boot menu)
echo    5. EFI shell runs Startup.nsh automatically
echo    6. After completion, reboot into BIOS
echo    7. Turn Secure Boot back ON
echo    8. Clear TPM (Device Security ^> Clear TPM)
echo    9. Boot Windows, run PostBoot.exe
echo   10. Create new Riot account, play Valorant
echo  ========================================
echo.
pause
