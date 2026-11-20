@echo off
setlocal
title HWID Spoofer - BYOVD Kernel Load
echo.
echo  =============================================
echo    HWID Spoofer - BYOVD Kernel Mapper
echo    No test signing required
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

:: Check files
if not exist "%~dp0build\mapper.exe" (
    echo  [ERROR] mapper.exe not found!
    echo          Build dulu: jalankan build.cmd dari VS Developer Prompt
    pause
    exit /b 1
)

if not exist "%~dp0build\hwid_spoofer.sys" (
    echo  [ERROR] hwid_spoofer.sys not found!
    echo          Build dulu: jalankan build.cmd dari VS Developer Prompt
    pause
    exit /b 1
)

:: Check vulnerable driver
set "VULN_DRV=%~dp0build\iqvw64e.sys"
if not exist "%VULN_DRV%" (
    echo  [ERROR] iqvw64e.sys not found di build\ folder!
    echo.
    echo  Kamu perlu vulnerable signed driver untuk BYOVD.
    echo  Taruh iqvw64e.sys di folder build\
    echo.
    echo  Atau pakai driver lain:
    echo    mapper.exe hwid_spoofer.sys namadriver.sys
    echo.
    pause
    exit /b 1
)

echo  [INFO] Files found:
echo    Driver:  build\hwid_spoofer.sys
echo    Mapper:  build\mapper.exe
echo    Vuln:    build\iqvw64e.sys
echo.
echo  [WARN] Ini akan load driver ke kernel memory.
echo         PC bisa BSOD kalau ada masalah.
echo         Vanguard mungkin block driver ini.
echo.
set /p CONFIRM="  Lanjut? (Y/N) > "
if /i not "%CONFIRM%"=="Y" (
    echo  Dibatalkan.
    pause
    exit /b 0
)

echo.
echo  [*] Loading driver via BYOVD mapper...
echo.
"%~dp0build\mapper.exe" "%~dp0build\hwid_spoofer.sys" "%VULN_DRV%"
echo.

if %errorlevel% equ 0 (
    echo  =============================================
    echo    DRIVER LOADED!
    echo  =============================================
    echo.
    echo    Disk IOCTL hooks   : ACTIVE
    echo    SMBIOS registry    : SPOOFED
    echo    NIC MAC            : SPOOFED
    echo    Machine GUID       : SPOOFED
    echo    Computer Name      : SPOOFED
    echo    Volume Serial      : SPOOFED
    echo    GPU Description    : SPOOFED
    echo.
    echo    Jalankan CHECK-HWID.bat untuk verifikasi.
    echo.
    echo    NOTE: Driver ada di memory saja.
    echo    Setelah reboot, harus load ulang.
    echo  =============================================
) else (
    echo  [ERROR] Loading gagal!
    echo          Cek output di atas untuk detail error.
    echo          Kemungkinan: vuln driver di-block, atau BSOD risk.
)

echo.
pause
