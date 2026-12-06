@echo off
title Cleanup HWID Boot Drivers
echo ============================================
echo   CLEANUP - Remove old boot drivers
echo ============================================
echo.
echo This will remove hwidtpm and hwidsvc boot drivers
echo so you can reinstall with the fixed version.
echo.
pause

echo.
echo [1] Stopping hwidtpm...
sc stop hwidtpm 2>nul
sc delete hwidtpm 2>nul
if exist "%SystemRoot%\System32\drivers\hwidtpm.sys" (
    del /f "%SystemRoot%\System32\drivers\hwidtpm.sys"
    echo   Deleted hwidtpm.sys
) else (
    echo   hwidtpm.sys not found (OK)
)

echo.
echo [2] Stopping hwidsvc...
sc stop hwidsvc 2>nul
sc delete hwidsvc 2>nul
if exist "%SystemRoot%\System32\drivers\hwidsvc.sys" (
    del /f "%SystemRoot%\System32\drivers\hwidsvc.sys"
    echo   Deleted hwidsvc.sys
) else (
    echo   hwidsvc.sys not found (OK)
)

echo.
echo [3] Disabling test signing (cleanup)...
bcdedit /set testsigning off 2>nul

echo.
echo ============================================
echo   DONE! Reboot, then run new spoofer.exe
echo   (Build 76) to reinstall both drivers.
echo ============================================
pause
