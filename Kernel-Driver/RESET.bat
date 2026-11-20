@echo off
setlocal
title HWID Spoofer - Reset Config
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    pause
    exit /b 1
)

echo  Ini akan hapus config lama dan generate HWID baru saat reboot.
set /p CONFIRM="  Lanjut? (Y/N) > "
if /i not "%CONFIRM%"=="Y" (
    echo  Dibatalkan.
    pause
    exit /b 0
)

reg delete "HKLM\SYSTEM\CurrentControlSet\Services\hwid_spoofer\Parameters" /f >nul 2>&1
echo  [DONE] Config dihapus. Reboot untuk generate HWID baru.
echo.
set /p REBOOT="  Reboot sekarang? (Y/N) > "
if /i "%REBOOT%"=="Y" shutdown /r /t 5 /c "HWID Spoofer - Generating new HWID..."
pause
