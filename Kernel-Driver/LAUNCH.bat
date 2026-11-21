@echo off
setlocal
title HWID Spoofer v5 — Boot Driver Engine

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    pause
    exit /b 1
)

:: Check launcher
if not exist "%~dp0build\launcher.exe" (
    echo  [ERROR] launcher.exe not found!
    echo          Build dulu: jalankan build.cmd dari VS Developer Prompt
    pause
    exit /b 1
)

:: Check driver
if not exist "%~dp0build\hwid_spoofer.sys" (
    echo  [ERROR] hwid_spoofer.sys not found!
    echo          Build dulu: jalankan build.cmd dari VS Developer Prompt
    pause
    exit /b 1
)

:: Check vulnerable driver (fallback chain: rtkio > iqvw64e > sawaf64e)
set VULN_FOUND=0
if exist "%~dp0build\rtkiow10x64.sys" set VULN_FOUND=1
if exist "%~dp0build\iqvw64e.sys" set VULN_FOUND=1
if exist "%~dp0build\sawaf64e.sys" set VULN_FOUND=1

if %VULN_FOUND%==0 (
    echo.
    echo  [ERROR] Tidak ada vulnerable driver di build\ folder!
    echo.
    echo  Taruh salah satu di folder build\:
    echo    - rtkiow10x64.sys  (Realtek IO - recommended)
    echo    - iqvw64e.sys      (Intel NAL)
    echo    - sawaf64e.sys     (Intel NAL renamed)
    echo.
    pause
    exit /b 1
)

:: Launch (launcher handles fallback internally)
"%~dp0build\launcher.exe" "%~dp0build\hwid_spoofer.sys"
