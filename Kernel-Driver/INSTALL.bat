@echo off
setlocal
title HWID Spoofer Driver - Install
echo.
echo  =============================================
echo    HWID Spoofer - Kernel Driver Install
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

:: Check driver file
if not exist "%~dp0hwid_spoofer.sys" (
    echo  [ERROR] hwid_spoofer.sys not found!
    echo          Build dulu via GitHub Actions atau build.cmd
    pause
    exit /b 1
)

echo  [WARN] Driver ini butuh TEST SIGNING mode.
echo         Vanguard TIDAK JALAN di test signing mode.
echo         Untuk games lain (FACEIT, EAC, dll) bisa works.
echo.
echo         Untuk Valorant, pakai EFI spoofer (USB/internal).
echo.
set /p CONFIRM="  Lanjut install? (Y/N) > "
if /i not "%CONFIRM%"=="Y" (
    echo  Dibatalkan.
    pause
    exit /b 0
)

echo.
echo  [STEP 1] Enabling test signing...
bcdedit /set testsigning on >nul 2>&1
if %errorlevel% equ 0 (
    echo  [DONE] Test signing enabled
) else (
    echo  [WARN] Gagal enable test signing
    echo         Coba: bcdedit /set nointegritychecks on
    bcdedit /set nointegritychecks on >nul 2>&1
)

echo  [STEP 2] Copying driver...
copy /Y "%~dp0hwid_spoofer.sys" "%SystemRoot%\System32\drivers\hwid_spoofer.sys" >nul
echo  [DONE] Driver copied to System32\drivers

echo  [STEP 3] Installing test certificate...
if exist "%~dp0HWIDTestCert.cer" (
    certutil -addstore TrustedPublisher "%~dp0HWIDTestCert.cer" >nul 2>&1
    certutil -addstore Root "%~dp0HWIDTestCert.cer" >nul 2>&1
    echo  [DONE] Test certificate installed
) else (
    echo  [INFO] No test certificate found, skipping
)

echo  [STEP 4] Creating driver service...
sc stop hwid_spoofer >nul 2>&1
sc delete hwid_spoofer >nul 2>&1
sc create hwid_spoofer type= kernel start= system binPath= "%SystemRoot%\System32\drivers\hwid_spoofer.sys" >nul
if %errorlevel% equ 0 (
    echo  [DONE] Service created (auto-start at boot)
) else (
    echo  [ERROR] Service creation failed!
    pause
    exit /b 1
)

echo.
echo  =============================================
echo    INSTALL COMPLETE
echo  =============================================
echo.
echo    Driver: %SystemRoot%\System32\drivers\hwid_spoofer.sys
echo    Service: hwid_spoofer (SYSTEM_START)
echo.
echo    REBOOT REQUIRED untuk:
echo      1. Activate test signing
echo      2. Start driver
echo      3. Apply HWID spoof
echo.
echo    Setelah reboot:
echo      - Driver jalan otomatis
echo      - SMBIOS, NIC MAC di-spoof
echo      - Config disimpan, nilai SAMA tiap boot
echo      - Jalankan CHECK-HWID.bat untuk verifikasi
echo.
echo    Untuk generate HWID baru: jalankan RESET.bat
echo    Untuk uninstall: jalankan UNINSTALL.bat
echo  =============================================
echo.
set /p REBOOT="  Reboot sekarang? (Y/N) > "
if /i "%REBOOT%"=="Y" shutdown /r /t 5 /c "HWID Spoofer - Rebooting..."
pause
