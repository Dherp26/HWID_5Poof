@echo off
setlocal
title HWID Matrix Spoof — Kernel Engine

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

:: Check vulnerable driver
if not exist "%~dp0build\iqvw64e.sys" (
    echo.
    echo  [ERROR] iqvw64e.sys not found di build\ folder!
    echo.
    echo  Kamu perlu vulnerable signed driver untuk BYOVD.
    echo  Taruh iqvw64e.sys di folder build\
    echo.
    pause
    exit /b 1
)

:: Launch
"%~dp0build\launcher.exe" "%~dp0build\hwid_spoofer.sys" "%~dp0build\iqvw64e.sys"
