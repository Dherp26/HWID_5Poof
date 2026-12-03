@echo off
setlocal enabledelayedexpansion
title HWID Spoofer - Baton Drop Setup (Secure Boot ON)
echo.
echo  =============================================
echo    HWID Spoofer - Baton Drop USB Setup
echo    Secure Boot TETAP ON - Fully Automatic
echo    CVE-2022-21894 Boot Chain
echo  =============================================
echo.

:: Auto-detect USB drive (removable, not C:)
set "USBDRIVE="
for %%D in (D E F G H I J K L) do (
    if exist "%%D:\" (
        for /f "tokens=2 delims==" %%T in ('wmic logicaldisk where "DeviceID='%%D:'" get DriveType /value 2^>nul ^| find "DriveType"') do (
            if "%%T"=="2" (
                set "USBDRIVE=%%D"
                goto :found_usb
            )
        )
    )
)

echo [ERROR] USB drive tidak ditemukan!
echo         Colokkan USB drive dan jalankan ulang script ini.
timeout /t 10
exit /b 1

:found_usb
echo [OK] USB drive terdeteksi: %USBDRIVE%:\
echo.

:: Get script directory
set "SRCDIR=%~dp0"
set "EFIDIR=%SRCDIR%..\EFI-Spoofer"

:: Verify required files
echo [CHECK] Verifying files...
set "MISSING=0"
set "BATDIR=%EFIDIR%\batondrop"

if not exist "%BATDIR%\bootmgfw_vuln.efi" (echo [MISS] bootmgfw_vuln.efi & set "MISSING=1")
if not exist "%BATDIR%\hvloader_vuln.efi"  (echo [MISS] hvloader_vuln.efi & set "MISSING=1")
if not exist "%BATDIR%\bcd_stage1"         (echo [MISS] bcd_stage1 & set "MISSING=1")
if not exist "%BATDIR%\bcd_stage2"         (echo [MISS] bcd_stage2 & set "MISSING=1")

:: Check for mcupdate DLL and hwid_rt.efi
set "MCUPDATE="
if exist "%BATDIR%\mcupdate_original.dll" set "MCUPDATE=%BATDIR%\mcupdate_original.dll"
if exist "%EFIDIR%\mcupdate_GenuineIntel.dll" set "MCUPDATE=%EFIDIR%\mcupdate_GenuineIntel.dll"
if "%MCUPDATE%"=="" (echo [MISS] mcupdate_GenuineIntel.dll & set "MISSING=1")

set "HWIDRT="
if exist "%SRCDIR%hwid_rt.efi" set "HWIDRT=%SRCDIR%hwid_rt.efi"
if exist "%EFIDIR%\hwid_rt.efi" set "HWIDRT=%EFIDIR%\hwid_rt.efi"
if "%HWIDRT%"=="" (echo [MISS] hwid_rt.efi & set "MISSING=1")

if "%MISSING%"=="1" (
    echo.
    echo [ERROR] File yang dibutuhkan tidak lengkap!
    timeout /t 10
    exit /b 1
)
echo [OK] Semua file ditemukan
echo.

:: Create directory structure
echo [STEP 1] Membuat struktur EFI di USB...
mkdir "%USBDRIVE%:\EFI\Boot" 2>nul
mkdir "%USBDRIVE%:\EFI\Microsoft\Boot" 2>nul

:: Copy Baton Drop chain
echo [STEP 2] Copy bootmgfw_vuln.efi sebagai BOOTX64.EFI (MS-signed)...
copy /Y "%BATDIR%\bootmgfw_vuln.efi" "%USBDRIVE%:\EFI\Boot\bootx64.efi" >nul

echo [STEP 3] Copy hvloader_vuln.efi (MS-signed)...
copy /Y "%BATDIR%\hvloader_vuln.efi" "%USBDRIVE%:\EFI\Boot\hvloader.efi" >nul

echo [STEP 4] Copy mcupdate DLL (payload)...
copy /Y "%MCUPDATE%" "%USBDRIVE%:\EFI\Boot\mcupdate_GenuineIntel.dll" >nul
copy /Y "%MCUPDATE%" "%USBDRIVE%:\EFI\Boot\mcupdate_AuthenticAMD.dll" >nul

echo [STEP 5] Copy hwid_rt.efi (runtime spoofer driver)...
copy /Y "%HWIDRT%" "%USBDRIVE%:\EFI\Boot\hwid_rt.efi" >nul

echo [STEP 6] Copy BCD (boot configuration)...
copy /Y "%BATDIR%\bcd_stage1" "%USBDRIVE%:\EFI\Boot\BCD" >nul
copy /Y "%BATDIR%\bcd_stage2" "%USBDRIVE%:\EFI\Microsoft\Boot\BCD" >nul

:: Also copy bootmgfw to Microsoft path as fallback
copy /Y "%BATDIR%\bootmgfw_vuln.efi" "%USBDRIVE%:\EFI\Microsoft\Boot\bootmgfw.efi" >nul

:: Copy kernel driver if available
if exist "%SRCDIR%hwid_spoofer.sys" (
    echo [STEP 7] Copy hwid_spoofer.sys ^(kernel driver^)...
    copy /Y "%SRCDIR%hwid_spoofer.sys" "%USBDRIVE%:\EFI\Boot\hwid_spoofer.sys" >nul
) else (
    echo [INFO] hwid_spoofer.sys tidak ada ^(optional^)
)

echo.
echo  =============================================
echo    USB SETUP SELESAI - BATON DROP
echo  =============================================
echo.
echo    Drive: %USBDRIVE%:\
echo.
echo    Boot chain (Secure Boot ON):
echo      Firmware (Secure Boot verifies signature)
echo       -^> bootx64.efi (bootmgfw_vuln, MS-signed, OK)
echo       -^> hvloader.efi (MS-signed, OK)
echo       -^> mcupdate_GenuineIntel.dll (payload)
echo       -^> hwid_rt.efi (EFI runtime spoofer)
echo       -^> Windows Boot Manager
echo.
echo    Yang di-spoof:
echo      - SMBIOS serial (LENOVO manufacturer tetap)
echo      - NIC MAC address (real OUI prefix)
echo      - TPM manufacturer + event log
echo      - WBCL/measured boot log
echo      - EFI variables (MachineId, UUID, etc.)
echo      - SecureBoot=1, SetupMode=0 (via hook)
echo      - Kernel: DSE bypass + disk/NIC dispatch
echo.
echo  =============================================
echo    CARA PAKAI
echo  =============================================
echo.
echo    1. Jalankan REBOOT-TO-USB.bat (atau)
echo       Buka Settings ^> Recovery ^> Advanced Startup
echo       ^> Restart now ^> Use a device ^> USB
echo.
echo    2. Spoofer jalan otomatis, langsung boot Windows
echo    3. Buka Valorant dan main
echo.
echo    Cabut USB = boot Windows normal (tanpa spoof)
echo  =============================================
echo.
timeout /t 15
