@echo off
setlocal enabledelayedexpansion
title HWID Spoofer - Internal EFI Install (Permanent)
echo.
echo  =============================================
echo    HWID Spoofer - Install to Internal EFI
echo    PreLoader + HashTool (Secure Boot ON)
echo  =============================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    echo.
    pause
    exit /b 1
)

echo  [CHECK] Verifying required files...
if not exist "%~dp0PreLoader.efi" (
    echo  [ERROR] PreLoader.efi not found!
    echo          Download from Linux Foundation
    pause
    exit /b 1
)
if not exist "%~dp0hwid.efi" (
    echo  [ERROR] hwid.efi not found!
    pause
    exit /b 1
)
if not exist "%~dp0HashTool.efi" (
    echo  [ERROR] HashTool.efi not found!
    pause
    exit /b 1
)
echo  [OK] All files found
echo.

:: Mount EFI partition
echo  [STEP 1] Mounting EFI partition...
set "EFIDRIVE="
for %%L in (S T U V W) do (
    mountvol %%L: /s >nul 2>&1
    if !errorlevel! equ 0 (
        set "EFIDRIVE=%%L:"
        goto :mounted
    )
)
echo  [ERROR] Gagal mount EFI partition!
echo          Coba jalankan dari Command Prompt Admin
pause
exit /b 1

:mounted
echo  [OK] EFI partition mounted at %EFIDRIVE%
echo.

:: Check bootmgfw.efi exists
if not exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw.efi" (
    echo  [ERROR] bootmgfw.efi not found at %EFIDRIVE%\EFI\Microsoft\Boot\
    echo          Windows boot manager missing?
    mountvol %EFIDRIVE% /d >nul 2>&1
    pause
    exit /b 1
)

:: Check if already installed
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" (
    echo  [INFO] Spoofer sudah ter-install sebelumnya.
    echo         Mau update? ^(Y/N^)
    set /p CONFIRM="         > "
    if /i not "!CONFIRM!"=="Y" (
        echo  [CANCEL] Dibatalkan.
        mountvol %EFIDRIVE% /d >nul 2>&1
        pause
        exit /b 0
    )
    echo.
    echo  [INFO] Updating existing install...
    goto :install_files
)

:: Backup original bootmgfw.efi
echo  [STEP 2] Backing up Windows Boot Manager...
copy "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw.efi" "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" >nul
if %errorlevel% neq 0 (
    echo  [ERROR] Gagal backup bootmgfw.efi!
    mountvol %EFIDRIVE% /d >nul 2>&1
    pause
    exit /b 1
)
echo  [DONE] Original backed up: bootmgfw_original.efi
echo.

:install_files
:: Install PreLoader as bootmgfw.efi
echo  [STEP 3] Installing PreLoader as bootmgfw.efi...
copy /Y "%~dp0PreLoader.efi" "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw.efi" >nul
echo  [DONE] PreLoader installed (MS-signed, Secure Boot OK)

:: Install hwid.efi as loader.efi
echo  [STEP 4] Installing HWID Spoofer as loader.efi...
copy /Y "%~dp0hwid.efi" "%EFIDRIVE%\EFI\Microsoft\Boot\loader.efi" >nul
echo  [DONE] Spoofer installed

:: Install HashTool
echo  [STEP 5] Installing HashTool...
copy /Y "%~dp0HashTool.efi" "%EFIDRIVE%\EFI\Microsoft\Boot\HashTool.efi" >nul
echo  [DONE] HashTool installed

echo.
echo  [STEP 6] Verifying installation...
echo.
echo  Files di %EFIDRIVE%\EFI\Microsoft\Boot\:
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw.efi" echo    bootmgfw.efi          = PreLoader (MS-signed)
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\loader.efi" echo    loader.efi            = HWID Spoofer
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\HashTool.efi" echo    HashTool.efi          = Hash enrollment tool
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" echo    bootmgfw_original.efi = Windows Boot Manager (backup)

:: Unmount
mountvol %EFIDRIVE% /d >nul 2>&1

echo.
echo  =============================================
echo    INSTALL COMPLETE - PERMANENT MODE
echo  =============================================
echo.
echo    Boot chain (tiap boot, otomatis):
echo      Firmware
echo       -^> PreLoader (bootmgfw.efi, MS-signed)
echo       -^> loader.efi (HWskID Spoofer)
echo       -^> bootmgfw_original.efi (Windows)
echo.
echo    Secure Boot tetap ON!
echo.
echo  =============================================
echo    FIRST REBOOT (jika hash belum enrolled)
echo  =============================================
echo.
echo    1. Reboot
echo    2. Kalau muncul "Failed to start loader"
echo       ^> OK ^> HashTool ^> Enroll Hash
echo       ^> Pilih loader.efi ^> Confirm ^> Exit
echo    3. Reboot lagi ^> spoofer jalan otomatis
echo    4. Hash disimpan permanen, cukup sekali
echo.
echo    Kalau hash sudah enrolled (dari USB test),
echo    langsung jalan tanpa perlu enroll lagi.
echo.
echo    Untuk uninstall: UNINSTALL-INTERNAL.bat
echo  =============================================
echo.
pause
