@echo off
title Driver Intercept - Copy Before Delete
color 0E

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] HARUS RUN AS ADMINISTRATOR
    pause
    exit /b 1
)

echo ============================================================
echo   DRIVER INTERCEPT
echo   Copy driver .sys yang di-download spoofer sebelum dihapus
echo ============================================================
echo.
echo   Jalankan ini DULU, baru jalankan spoofer target.
echo   Script akan monitor dan copy semua .sys baru.
echo.
echo   Output: %~dp0intercepted-drivers\
echo.

powershell -ExecutionPolicy Bypass -File "%~dp0intercept-driver.ps1"
pause
