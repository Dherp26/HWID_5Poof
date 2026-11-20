@echo off
setlocal
title HWID Spoofer - Generate New Random Values
echo.
echo  =============================================
echo    HWID Spoofer - Reset / New Random Values
echo  =============================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    pause
    exit /b 1
)

if not exist "%ProgramData%\HWIDSpoofer\spoofer.ps1" (
    echo  [ERROR] Spoofer belum di-install!
    echo          Jalankan INSTALL.bat dulu.
    pause
    exit /b 1
)

echo  Ini akan generate random values BARU.
echo  HWID lama diganti dengan yang baru.
echo.
set /p CONFIRM="  Lanjut? (Y/N) > "
if /i not "%CONFIRM%"=="Y" (
    echo  Dibatalkan.
    pause
    exit /b 0
)

echo.
echo  [STEP 1] Deleting old config...
if exist "%ProgramData%\HWIDSpoofer\config.json" del "%ProgramData%\HWIDSpoofer\config.json"

echo  [STEP 2] Running spoofer (new random values)...
powershell -ExecutionPolicy Bypass -File "%ProgramData%\HWIDSpoofer\spoofer.ps1"

echo.
echo  [DONE] New HWID values generated and applied!
echo.
echo    Registry values  : langsung aktif
echo    Volume serial    : aktif setelah reboot
echo    Computer name    : aktif setelah reboot
echo.
echo    Jalankan CHECK-HWID.bat untuk verifikasi.
echo.
set /p REBOOT="  Reboot sekarang? (Y/N) > "
if /i "%REBOOT%"=="Y" shutdown /r /t 5 /c "HWID Spoofer - New HWID values..."
pause
