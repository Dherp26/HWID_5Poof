@echo off
setlocal enabledelayedexpansion
title Carbon Spoofer — Fiddler HTTPS Capture
color 0B

set "OUTDIR=%USERPROFILE%\Desktop\carbon-capture-fiddler"
set "LOADER=%USERPROFILE%\Downloads\permkernel\Loader\Loader.exe"
set "MITM_PORT=8888"

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

echo.
echo === Carbon Spoofer — Fiddler HTTPS Capture ===
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Jalankan sebagai Administrator!
    pause
    exit /b 1
)

:: Auto-install Python if missing
where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Python tidak ditemukan, installing...
    where winget >nul 2>&1
    if %errorlevel% neq 0 (
        echo [ERROR] winget tidak tersedia — install Python manual dari python.org
        pause
        exit /b 1
    )
    winget install Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    if %errorlevel% neq 0 (
        echo [ERROR] Python install gagal
        pause
        exit /b 1
    )
    :: Refresh PATH
    set "PATH=%LOCALAPPDATA%\Programs\Python\Python312;%LOCALAPPDATA%\Programs\Python\Python312\Scripts;%PATH%"
    echo [DONE] Python installed
)

:: Check if mitmdump available (mitmproxy — free, CLI, HTTPS decrypt)
where mitmdump >nul 2>&1
if %errorlevel% equ 0 (
    echo [INFO] mitmdump ditemukan — pakai mitmproxy mode
    goto :mitm_mode
)

:: Check if Fiddler CLI available
where FiddlerCap >nul 2>&1
if %errorlevel% equ 0 (
    echo [INFO] FiddlerCap ditemukan
    goto :fiddler_mode
)

:: Neither found — use built-in netsh + proxy trick
echo [INFO] mitmdump/Fiddler tidak ditemukan
echo.
echo Pilih mode:
echo   1. Install mitmproxy otomatis (recommended, free, auto HTTPS decrypt)
echo   2. Manual — saya sudah punya Fiddler terbuka
echo   3. Skip, pakai netsh trace saja
echo.
choice /c 123 /n /m "Pilih [1/2/3]: "
if %errorlevel% equ 1 goto :install_mitm
if %errorlevel% equ 2 goto :manual_fiddler
if %errorlevel% equ 3 goto :netsh_only

:install_mitm
echo.
echo [INSTALL] Downloading mitmproxy...
where pip >nul 2>&1
if %errorlevel% neq 0 (
    where python >nul 2>&1
    if %errorlevel% neq 0 (
        echo [ERROR] Python tidak terinstall
        echo         Download dari python.org atau pakai: winget install Python.Python.3.12
        echo.
        echo Atau install mitmproxy manual:
        echo   winget install mitmproxy
        echo   atau download dari https://mitmproxy.org
        pause
        exit /b 1
    )
)
pip install mitmproxy >nul 2>&1
if %errorlevel% neq 0 (
    echo [WARN] pip install gagal, coba winget...
    winget install mitmproxy --accept-package-agreements --accept-source-agreements >nul 2>&1
)
where mitmdump >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] mitmproxy install gagal
    echo         Manual: https://mitmproxy.org atau winget install mitmproxy
    pause
    exit /b 1
)
echo [DONE] mitmproxy installed
goto :mitm_mode

:: =============================================
:: MODE 1: mitmproxy (best — full HTTPS decrypt)
:: =============================================
:mitm_mode
echo.
echo === MITMPROXY MODE ===
echo.

:: Write filter script
(
    echo """mitmproxy addon — log semua request/response ke file"""
    echo import json, os, time
    echo.
    echo OUTDIR = os.environ.get^("CAPTURE_DIR", os.path.expanduser^("~\\Desktop\\carbon-capture-fiddler"^)^)
    echo LOG = os.path.join^(OUTDIR, "urls.txt"^)
    echo DETAIL = os.path.join^(OUTDIR, "full_log.json"^)
    echo DOWNLOADS = os.path.join^(OUTDIR, "downloads"^)
    echo os.makedirs^(DOWNLOADS, exist_ok=True^)
    echo.
    echo entries = []
    echo.
    echo class CarbonCapture:
    echo     def response^(self, flow^):
    echo         url = flow.request.pretty_url
    echo         method = flow.request.method
    echo         status = flow.response.status_code
    echo         content_type = flow.response.headers.get^("content-type", ""^)
    echo         content_len = len^(flow.response.content^) if flow.response.content else 0
    echo.
    echo         line = f"[{time.strftime^('%%H:%%M:%%S'^)}] {method} {status} {url} ({content_len} bytes, {content_type})"
    echo         print^(line^)
    echo.
    echo         with open^(LOG, "a", encoding="utf-8"^) as f:
    echo             f.write^(line + "\n"^)
    echo.
    echo         entry = {
    echo             "time": time.strftime^("%%H:%%M:%%S"^),
    echo             "method": method,
    echo             "url": url,
    echo             "status": status,
    echo             "request_headers": dict^(flow.request.headers^),
    echo             "response_headers": dict^(flow.response.headers^),
    echo             "content_type": content_type,
    echo             "content_length": content_len
    echo         }
    echo         entries.append^(entry^)
    echo.
    echo         with open^(DETAIL, "w", encoding="utf-8"^) as f:
    echo             json.dump^(entries, f, indent=2^)
    echo.
    echo         # Save binary downloads (drivers, exe)
    echo         if content_len ^> 10000 and ^(
    echo             ".sys" in url or ".exe" in url or ".dll" in url or
    echo             "octet-stream" in content_type or
    echo             "application/x-" in content_type or
    echo             "cdn.discordapp.com" in url
    echo         ^):
    echo             fname = url.split^("/"^)[-1].split^("?"^)[0]
    echo             if not fname or len^(fname^) ^> 100:
    echo                 fname = f"download_{len^(entries^)}.bin"
    echo             path = os.path.join^(DOWNLOADS, fname^)
    echo             with open^(path, "wb"^) as f:
    echo                 f.write^(flow.response.content^)
    echo             print^(f"  [SAVED] {path} ({content_len} bytes)"^)
    echo             with open^(LOG, "a", encoding="utf-8"^) as f:
    echo                 f.write^(f"  [SAVED] {path}\n"^)
    echo.
    echo addons = [CarbonCapture^(^)]
) > "%OUTDIR%\capture_addon.py"

echo [1/4] Setting system proxy to localhost:%MITM_PORT%...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 1 /f >nul
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer /t REG_SZ /d "127.0.0.1:%MITM_PORT%" /f >nul

echo [2/4] Starting mitmdump (HTTPS intercept)...
set "CAPTURE_DIR=%OUTDIR%"
start "MITM Proxy" cmd /c "mitmdump --mode regular@%MITM_PORT% --ssl-insecure -s "%OUTDIR%\capture_addon.py" 2>&1 | tee "%OUTDIR%\mitm_output.txt""
timeout /t 3 >nul

echo [3/4] Installing mitmproxy CA certificate...
if exist "%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer" (
    certutil -addstore -user Root "%USERPROFILE%\.mitmproxy\mitmproxy-ca-cert.cer" >nul 2>&1
    echo       CA cert installed (HTTPS decrypt active)
) else (
    echo       [WARN] CA cert not found yet — run mitmdump once first
    echo              lalu restart script ini
)

echo [4/4] Ready!
echo.
echo =============================================
echo   SEKARANG JALANKAN LOADER.EXE
echo   %LOADER%
echo.
echo   Semua HTTPS URLs akan ter-capture!
echo =============================================
echo.
echo Tekan ENTER setelah Loader.exe selesai...
pause >nul

:: Cleanup proxy
echo.
echo Cleaning up...
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyEnable /t REG_DWORD /d 0 /f >nul
taskkill /fi "windowtitle eq MITM Proxy" /f >nul 2>&1

goto :show_results

:: =============================================
:: MODE 2: Manual Fiddler
:: =============================================
:manual_fiddler
echo.
echo === MANUAL FIDDLER MODE ===
echo.
echo Pastikan di Fiddler:
echo   1. Tools ^> Options ^> HTTPS ^> Decrypt HTTPS traffic = CHECKED
echo   2. File ^> Capture Traffic = ON
echo.
echo Tekan ENTER kalau Fiddler sudah siap...
pause >nul
echo.
echo Sekarang jalankan Loader.exe: %LOADER%
echo.
echo Tekan ENTER setelah Loader selesai...
pause >nul
echo.
echo Export dari Fiddler:
echo   1. Select All (Ctrl+A)
echo   2. File ^> Export Sessions ^> All Sessions
echo   3. Format: HTTPArchive v1.2 (.har)
echo   4. Save ke: %OUTDIR%\capture.har
echo.
echo Tekan ENTER setelah export...
pause >nul

if exist "%OUTDIR%\capture.har" (
    echo Parsing HAR file...
    (
        echo import json, sys
        echo with open^(sys.argv[1], 'r', encoding='utf-8'^) as f:
        echo     har = json.load^(f^)
        echo for entry in har['log']['entries']:
        echo     req = entry['request']
        echo     resp = entry['response']
        echo     size = resp['content'].get^('size', 0^)
        echo     url = req['url']
        echo     print^(f"[{req['method']}] {resp['status']} {url} ({size} bytes)"^)
    ) > "%OUTDIR%\_parse.py"
    python "%OUTDIR%\_parse.py" "%OUTDIR%\capture.har" > "%OUTDIR%\urls.txt" 2>nul
    if %errorlevel% neq 0 (
        echo [WARN] Python parse failed — buka HAR manual di browser
    )
    del "%OUTDIR%\_parse.py" 2>nul
) else (
    echo [SKIP] capture.har not found
)

goto :show_results

:: =============================================
:: MODE 3: netsh only (no HTTPS decrypt)
:: =============================================
:netsh_only
echo.
echo === NETSH TRACE MODE (no HTTPS decrypt) ===
echo Pakai capture-urls.bat untuk mode ini
echo.
call "%~dp0capture-urls.bat"
exit /b

:: =============================================
:: Show results
:: =============================================
:show_results
echo.
echo === RESULTS ===
echo.
if exist "%OUTDIR%\urls.txt" (
    echo --- Captured URLs ---
    type "%OUTDIR%\urls.txt"
    echo.

    echo --- Interesting URLs ---
    findstr /i "keyauth discord cdn attachment .sys .exe .dll" "%OUTDIR%\urls.txt" 2>nul
    echo.

    echo --- Downloaded files ---
    if exist "%OUTDIR%\downloads" (
        dir "%OUTDIR%\downloads" 2>nul
    ) else (
        echo   (none)
    )
) else (
    echo   No URLs captured
)

if exist "%OUTDIR%\full_log.json" (
    echo.
    echo Detail log: %OUTDIR%\full_log.json
)

echo.
echo Output: %OUTDIR%
echo.
pause
