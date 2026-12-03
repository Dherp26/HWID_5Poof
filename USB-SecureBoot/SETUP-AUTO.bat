@echo off
setlocal enabledelayedexpansion
title HWID Spoofer - Auto USB Setup (PreLoader, No Keypress)
echo.
echo  =============================================
echo    HWID Spoofer - PreLoader USB Setup
echo    Fully Automatic - No Keypress Required
echo  =============================================
echo.

:: Auto-detect USB drive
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
timeout /t 10
exit /b 1

:found_usb
echo [OK] USB drive: %USBDRIVE%:\
echo.

set "SRCDIR=%~dp0"

:: Check files
echo [CHECK] Verifying files...
set "OK=1"
if not exist "%SRCDIR%PreLoader.efi" (echo [MISS] PreLoader.efi & set "OK=0")
if not exist "%SRCDIR%loader.efi"    (echo [MISS] loader.efi & set "OK=0")
if not exist "%SRCDIR%hwid_rt.efi"   (echo [MISS] hwid_rt.efi & set "OK=0")
if not exist "%SRCDIR%HashTool.efi"  (echo [MISS] HashTool.efi & set "OK=0")

if "%OK%"=="0" (
    echo [ERROR] File tidak lengkap!
    timeout /t 10
    exit /b 1
)
echo [OK] Semua file ada
echo.

:: Setup USB
echo [STEP 1] Membuat direktori...
mkdir "%USBDRIVE%:\EFI\BOOT" 2>nul

echo [STEP 2] Copy PreLoader sebagai BOOTX64.EFI (MS-signed)...
copy /Y "%SRCDIR%PreLoader.efi" "%USBDRIVE%:\EFI\BOOT\BOOTX64.EFI" >nul

echo [STEP 3] Copy loader.efi...
copy /Y "%SRCDIR%loader.efi" "%USBDRIVE%:\EFI\BOOT\loader.efi" >nul

echo [STEP 4] Copy hwid_rt.efi (runtime driver)...
copy /Y "%SRCDIR%hwid_rt.efi" "%USBDRIVE%:\EFI\BOOT\hwid_rt.efi" >nul

echo [STEP 5] Copy HashTool.efi...
copy /Y "%SRCDIR%HashTool.efi" "%USBDRIVE%:\EFI\BOOT\HashTool.efi" >nul

if exist "%SRCDIR%hwid_spoofer.sys" (
    echo [STEP 6] Copy hwid_spoofer.sys...
    copy /Y "%SRCDIR%hwid_spoofer.sys" "%USBDRIVE%:\EFI\BOOT\hwid_spoofer.sys" >nul
)

echo.
echo  =============================================
echo    USB SETUP SELESAI - PRELOADER
echo  =============================================
echo.
echo    Drive: %USBDRIVE%:\
echo.
echo    Boot chain:
echo      Firmware
echo       -^> BOOTX64.EFI (PreLoader, MS-signed)
echo       -^> loader.efi (loads hwid_rt + chains Windows)
echo       -^> hwid_rt.efi (EFI runtime spoofer)
echo       -^> bootmgfw.efi (Windows)
echo.
echo  =============================================
echo    CATATAN PENTING
echo  =============================================
echo.
echo    Secure Boot harus OFF di BIOS:
echo      1. Masuk BIOS (tekan F2 saat boot)
echo      2. Security -^> Secure Boot -^> Disabled
echo      3. Save ^& Exit
echo.
echo    Spoofer akan hook SecureBoot=1 supaya
echo    Windows/Vanguard pikir SB masih ON.
echo    TPM log juga di-hijack ke synthetic clean log.
echo.
echo    Kalau SB ON dan belum enroll hash:
echo      PreLoader buka HashTool otomatis
echo      Pilih "Enroll hash" -^> loader.efi -^> Y
echo      Cukup sekali, hash disimpan permanen
echo.
echo  =============================================
echo.
timeout /t 15
