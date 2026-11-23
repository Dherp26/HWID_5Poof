@echo off
:: Build HWID Spoofer GUI App — Single EXE with embedded drivers
:: Requires Visual Studio / MSVC Build Tools
:: Run from VS Developer Command Prompt

echo ========================================
echo   HWID Spoofer - Build Script
echo ========================================
echo.

:: Create drivers directory for resource embedding
if not exist drivers mkdir drivers

:: Copy driver files if available
if exist ..\Kernel-Driver\drivers\rtkiow10x64.sys (
    copy /Y ..\Kernel-Driver\drivers\rtkiow10x64.sys drivers\ >nul
    echo [+] rtkiow10x64.sys copied
)
if exist ..\Kernel-Driver\build\hwid_spoofer.sys (
    copy /Y ..\Kernel-Driver\build\hwid_spoofer.sys drivers\ >nul
    echo [+] hwid_spoofer.sys copied
)

:: Check if driver files exist for embedding
if not exist drivers\hwid_spoofer.sys (
    echo [!] WARNING: drivers\hwid_spoofer.sys not found
    echo     Compile the kernel driver first, or place it in App\drivers\
    echo     Building without embedded driver...
)
if not exist drivers\rtkiow10x64.sys (
    echo [!] WARNING: drivers\rtkiow10x64.sys not found
)
if not exist drivers\sawaf64e.sys (
    echo [!] WARNING: drivers\sawaf64e.sys not found — NAL fallback unavailable
)

:: Compile resource file
echo.
echo [*] Compiling resources...
rc /nologo app.rc
if errorlevel 1 (
    echo [-] Resource compile failed — building without resources
    set RES_OBJ=
) else (
    echo [+] Resources compiled
    set RES_OBJ=app.res
)

:: Compile main source
echo [*] Compiling spoofer_app.c...
cl /nologo /O2 /W3 /MT /DUNICODE /D_UNICODE /Fe:spoofer.exe spoofer_app.c %RES_OBJ% ^
    /link /SUBSYSTEM:WINDOWS /MANIFEST:NO ^
    user32.lib gdi32.lib ntdll.lib advapi32.lib setupapi.lib ^
    iphlpapi.lib shell32.lib comctl32.lib msimg32.lib

if errorlevel 1 (
    echo.
    echo [-] BUILD FAILED
    echo     Make sure you run this from VS Developer Command Prompt
    pause
    exit /b 1
)

:: Build cleaner
echo [*] Compiling cleaner.c...
cl /nologo /O2 /W3 /MT /DUNICODE /D_UNICODE /Fe:cleaner.exe cleaner.c ^
    /link /SUBSYSTEM:CONSOLE /MANIFEST:NO ^
    user32.lib advapi32.lib shell32.lib

if errorlevel 1 (
    echo [-] Cleaner build failed
) else (
    echo [+] cleaner.exe built
)

:: Cleanup
del /q *.obj 2>nul

echo.
echo ========================================
echo [+] BUILD SUCCESS
echo ========================================
echo.
echo   spoofer.exe  — GUI app (semua driver embedded)
echo   cleaner.exe  — Trace cleaner
echo.
pause
