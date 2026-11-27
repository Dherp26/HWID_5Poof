@echo off
setlocal enabledelayedexpansion
title Carbon Spoofer URL Capture
color 0B

set "OUTDIR=%USERPROFILE%\Desktop\carbon-capture"
set "LOADER=%USERPROFILE%\Downloads\permkernel\Loader\Loader.exe"

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo.
echo === Carbon Spoofer URL Capture ===
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Jalankan sebagai Administrator!
    echo         Klik kanan ^> Run as administrator
    pause
    exit /b 1
)

:: Step 1: Save DNS cache before
echo [1/4] Saving DNS cache (before)...
ipconfig /displaydns > "%OUTDIR%\dns_before.txt" 2>nul
echo       Done

:: Step 2: Start netsh trace
echo [2/4] Starting network trace...
netsh trace start capture=yes tracefile="%OUTDIR%\capture.etl" maxsize=100 overwrite=yes >nul 2>&1
echo       Network trace active

:: Step 3: Start connection monitor in background
echo [3/4] Starting TCP connection monitor...
start "TCP Monitor" /min cmd /c "%~dp0_tcp_monitor.bat" "%OUTDIR%"
timeout /t 1 >nul

:: Step 4: Ready
echo [4/4] Ready!
echo.
echo ============================================
echo   SEKARANG JALANKAN LOADER.EXE
echo   %LOADER%
echo ============================================
echo.
echo Tekan sembarang tombol SETELAH Loader.exe selesai...
pause >nul

:: Stop everything
echo.
echo Stopping capture...

:: Kill TCP monitor
taskkill /fi "windowtitle eq TCP Monitor" /f >nul 2>&1

:: DNS after
ipconfig /displaydns > "%OUTDIR%\dns_after.txt" 2>nul

:: Stop netsh
netsh trace stop >nul 2>&1

:: Generate report
echo Generating report...

(
    echo === Carbon Spoofer URL Capture Report ===
    echo Date: %date% %time%
    echo.
    echo --- New DNS Lookups ---
) > "%OUTDIR%\REPORT.txt"

:: DNS diff — find new entries
if exist "%OUTDIR%\_dns_new.tmp" del "%OUTDIR%\_dns_new.tmp"
for /f "tokens=2 delims=:" %%a in ('findstr /i "Record Name" "%OUTDIR%\dns_after.txt"') do (
    set "ENTRY=%%a"
    set "ENTRY=!ENTRY: =!"
    findstr /i /c:"!ENTRY!" "%OUTDIR%\dns_before.txt" >nul 2>&1
    if !errorlevel! neq 0 (
        echo   !ENTRY! >> "%OUTDIR%\_dns_new.tmp"
        echo   !ENTRY! >> "%OUTDIR%\REPORT.txt"
    )
)
if not exist "%OUTDIR%\_dns_new.tmp" (
    echo   ^(none detected^) >> "%OUTDIR%\REPORT.txt"
)

(
    echo.
    echo --- TCP Connections ---
) >> "%OUTDIR%\REPORT.txt"
if exist "%OUTDIR%\connections.txt" (
    type "%OUTDIR%\connections.txt" >> "%OUTDIR%\REPORT.txt"
) else (
    echo   ^(no connections logged^) >> "%OUTDIR%\REPORT.txt"
)

(
    echo.
    echo --- Active Connections Snapshot ---
) >> "%OUTDIR%\REPORT.txt"
if exist "%OUTDIR%\netstat.txt" (
    type "%OUTDIR%\netstat.txt" >> "%OUTDIR%\REPORT.txt"
)

(
    echo.
    echo --- Files ---
    echo   capture.etl      : Full packet capture
    echo   dns_before.txt   : DNS cache before
    echo   dns_after.txt    : DNS cache after
    echo   connections.txt  : TCP connections log
    echo   netstat.txt      : Netstat snapshot
    echo   REPORT.txt       : This file
    echo.
    echo --- Convert ETL to PCAP ---
    echo   Download etl2pcapng: github.com/microsoft/etl2pcapng
    echo   Run: etl2pcapng capture.etl capture.pcap
    echo   Open capture.pcap in Wireshark
) >> "%OUTDIR%\REPORT.txt"

:: Cleanup temp
if exist "%OUTDIR%\_dns_new.tmp" del "%OUTDIR%\_dns_new.tmp"

:: Show results
echo.
echo === RESULTS ===
echo.
color 0A
echo New DNS lookups:
if exist "%OUTDIR%\_dns_new.tmp" (
    type "%OUTDIR%\_dns_new.tmp"
) else (
    findstr /i "Record Name" "%OUTDIR%\dns_after.txt" > "%OUTDIR%\_after_names.tmp" 2>nul
    set "FOUND=0"
    for /f "tokens=2 delims=:" %%a in ('findstr /i "Record Name" "%OUTDIR%\dns_after.txt"') do (
        set "ENTRY=%%a"
        set "ENTRY=!ENTRY: =!"
        findstr /i /c:"!ENTRY!" "%OUTDIR%\dns_before.txt" >nul 2>&1
        if !errorlevel! neq 0 (
            echo   !ENTRY!
            set "FOUND=1"
        )
    )
    if "!FOUND!"=="0" echo   (none — mungkin pakai IP langsung atau cached)
    if exist "%OUTDIR%\_after_names.tmp" del "%OUTDIR%\_after_names.tmp"
)

echo.
echo TCP Connections:
if exist "%OUTDIR%\connections.txt" (
    type "%OUTDIR%\connections.txt"
) else (
    echo   (no connections logged)
)

echo.
color 0B
echo Output: %OUTDIR%
echo Report: %OUTDIR%\REPORT.txt
echo.
pause
