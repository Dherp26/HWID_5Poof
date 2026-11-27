@echo off
setlocal
title HWID Spoofer v7 — Boot Driver Engine

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    pause
    exit /b 1
)

:: Check launcher (same folder as this .bat)
if not exist "%~dp0launcher.exe" (
    echo  [ERROR] launcher.exe tidak ditemukan!
    echo          Pastikan launcher.exe ada di folder yang sama dengan LAUNCH.bat
    pause
    exit /b 1
)

:: Check driver
if not exist "%~dp0hwid_spoofer.sys" (
    echo  [ERROR] hwid_spoofer.sys tidak ditemukan!
    echo          Pastikan hwid_spoofer.sys ada di folder yang sama dengan LAUNCH.bat
    pause
    exit /b 1
)

:: Check vulnerable driver (fallback chain: rtkio > iqvw64e > sawaf64e)
set VULN_FOUND=0
if exist "%~dp0rtkiow10x64.sys" set VULN_FOUND=1
if exist "%~dp0iqvw64e.sys" set VULN_FOUND=1
if exist "%~dp0sawaf64e.sys" set VULN_FOUND=1

if %VULN_FOUND%==0 (
    echo.
    echo  [ERROR] Tidak ada vulnerable driver!
    echo.
    echo  Taruh salah satu di folder yang sama:
    echo    - rtkiow10x64.sys  (Realtek IO - recommended)
    echo    - iqvw64e.sys      (Intel NAL)
    echo    - sawaf64e.sys     (Intel NAL renamed)
    echo.
    pause
    exit /b 1
)

:: Launch
"%~dp0launcher.exe" "%~dp0hwid_spoofer.sys"
