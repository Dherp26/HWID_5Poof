@echo off
title HWID Checker - Comprehensive
echo.
echo  Launching comprehensive HWID checker...
echo.
powershell -ExecutionPolicy Bypass -File "%~dp0CHECK-HWID.ps1"
if %errorlevel% neq 0 (
    echo.
    echo  [FALLBACK] PowerShell gagal, pakai basic check:
    echo.
    echo  === SYSTEM (Type1) ===
    for /f "skip=1 tokens=*" %%a in ('wmic csproduct get vendor 2^>nul') do (
        for /f "tokens=*" %%b in ("%%a") do echo    Manufacturer : %%b
        goto :t1s
    )
    :t1s
    for /f "skip=1 tokens=*" %%a in ('wmic csproduct get identifyingnumber 2^>nul') do (
        for /f "tokens=*" %%b in ("%%a") do echo    Serial       : %%b
        goto :t2
    )
    :t2
    echo.
    echo  === BASEBOARD (Type2) ===
    for /f "skip=1 tokens=*" %%a in ('wmic baseboard get manufacturer 2^>nul') do (
        for /f "tokens=*" %%b in ("%%a") do echo    Manufacturer : %%b
        goto :mac
    )
    :mac
    echo.
    echo  === NIC MAC ===
    for /f "skip=1 tokens=*" %%a in ('wmic nic where "NetConnectionStatus=2" get macaddress 2^>nul') do (
        for /f "tokens=*" %%b in ("%%a") do if not "%%b"=="" echo    MAC          : %%b
    )
    echo.
    pause
)
