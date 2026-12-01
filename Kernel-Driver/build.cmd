@echo off
setlocal enabledelayedexpansion
:: Build hwid_spoofer.sys + mapper.exe
:: Run from "x64 Native Tools Command Prompt for VS" or GitHub Actions

echo === HWID Spoofer Kernel Driver v4 Build ===
echo.

if not exist build mkdir build

:: ========== Find WDK ==========
set "WDK_ROOT=C:\Program Files (x86)\Windows Kits\10"
set "WDK_VER="
for /d %%d in ("%WDK_ROOT%\Include\10.*") do set "WDK_VER=%%~nxd"

if "%WDK_VER%"=="" (
    echo [ERROR] WDK not found at %WDK_ROOT%
    echo         Install Windows Driver Kit from Microsoft
    exit /b 1
)
echo [INFO] WDK version: %WDK_VER%

set "INC_KM=%WDK_ROOT%\Include\%WDK_VER%\km"
set "INC_KM_CRT=%WDK_ROOT%\Include\%WDK_VER%\km\crt"
set "INC_SHARED=%WDK_ROOT%\Include\%WDK_VER%\shared"
set "LIB_KM=%WDK_ROOT%\Lib\%WDK_VER%\km\x64"

if not exist "%INC_KM%\ntddk.h" (
    echo [ERROR] ntddk.h not found — WDK incomplete
    exit /b 1
)

:: ========== Build Driver (.sys) ==========
echo.
echo [BUILD] Compiling driver (C)...
cl.exe /kernel /D_AMD64_ /DAMD64 /D_WIN64 /DNTDDI_VERSION=0x0A000007 ^
    /GS- /Gy /Gz /W3 /WX- /Zi /O2 ^
    /I"%INC_KM%" /I"%INC_KM_CRT%" /I"%INC_SHARED%" ^
    /Fo"build\\" /Fd"build\hwid_spoofer.pdb" ^
    /c src\driver.c

if %errorlevel% neq 0 (
    echo [ERROR] Driver compilation failed
    exit /b 1
)

echo [BUILD] Assembling VMX exit handler (ASM)...
ml64.exe /nologo /c /Fo"build\vmx_exit.obj" src\vmx_exit.asm

if %errorlevel% neq 0 (
    echo [ERROR] ASM compilation failed
    exit /b 1
)

echo [BUILD] Linking driver...
link.exe /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry ^
    /LIBPATH:"%LIB_KM%" ^
    /DEBUG /PDB:"build\hwid_spoofer.pdb" ^
    build\driver.obj build\vmx_exit.obj ^
    ntoskrnl.lib hal.lib wdmsec.lib ntstrsafe.lib BufferOverflowFastFailK.lib ^
    /OUT:build\hwid_spoofer.sys

if %errorlevel% neq 0 (
    echo [ERROR] Driver linking failed
    exit /b 1
)
echo [DONE] build\hwid_spoofer.sys

:: ========== Build Mapper (.exe) ==========
echo.
echo [BUILD] Compiling mapper...
cl.exe /O2 /W3 /D_AMD64_ /DUNICODE /D_UNICODE ^
    mapper\mapper.c ^
    /Fe"build\mapper.exe" ^
    /Fo"build\mapper.obj" ^
    /link ntdll.lib advapi32.lib

if %errorlevel% neq 0 (
    echo [ERROR] Mapper compilation failed
    exit /b 1
)
echo [DONE] build\mapper.exe

:: ========== Build Launcher v5 (.exe) ==========
echo.
echo [BUILD] Compiling launcher v5 (boot driver edition)...

:: Auto-copy BYOVD driver from drivers\ folder if not in build\
if not exist build\rtkiow10x64.sys (
    if exist drivers\rtkiow10x64.sys (
        copy drivers\rtkiow10x64.sys build\rtkiow10x64.sys >nul
        echo [INFO] Copied rtkiow10x64.sys from drivers\ to build\
    )
)

:: Compile resource file (embeds .sys files into .exe)
echo [BUILD] Compiling resources...
if exist build\rtkiow10x64.sys (
    rc.exe /fo build\launcher.res launcher\launcher.rc
    if %errorlevel% neq 0 (
        echo [WARN] Resource compilation failed — building without embedded drivers
        set "RES_OBJ="
    ) else (
        echo [DONE] Resources compiled (drivers embedded)
        set "RES_OBJ=build\launcher.res"
    )
) else (
    echo [INFO] rtkiow10x64.sys not in build\ — building without embedded drivers
    echo        Put rtkiow10x64.sys in build\ folder and rebuild for single-exe mode
    set "RES_OBJ="
)

cl.exe /O2 /W3 /D_AMD64_ /DUNICODE /D_UNICODE ^
    /I"launcher" ^
    launcher\launcher.c ^
    /Fe"build\launcher.exe" ^
    /Fo"build\launcher.obj" ^
    /link ntdll.lib advapi32.lib setupapi.lib iphlpapi.lib %RES_OBJ%

if %errorlevel% neq 0 (
    echo [WARN] Launcher compilation failed (non-critical)
) else (
    echo [DONE] build\launcher.exe
    if defined RES_OBJ (
        echo [INFO] Single-exe mode: drivers embedded in launcher.exe
    ) else (
        echo [INFO] External mode: place .sys files in same folder as launcher.exe
    )
)

:: ========== Summary ==========
echo.
echo === BUILD COMPLETE ===
echo.
echo   Driver:   build\hwid_spoofer.sys
echo   Mapper:   build\mapper.exe
echo   Launcher: build\launcher.exe
echo.
echo   Usage (recommended - boot driver mode):
echo     1. Place rtkiow10x64.sys (or iqvw64e.sys) in build\ folder
echo     2. Run: launcher.exe
echo     3. Reboot — driver loads before Vanguard
echo.
echo   Usage (BYOVD mapper - manual map mode):
echo     1. Place iqvw64e.sys in build\ folder
echo     2. Run: mapper.exe hwid_spoofer.sys
echo.
echo   Usage (test signing - non-Vanguard games):
echo     1. bcdedit /set testsigning on
echo     2. Run INSTALL.bat
echo.
dir build\hwid_spoofer.sys build\mapper.exe build\launcher.exe 2>nul
echo.
