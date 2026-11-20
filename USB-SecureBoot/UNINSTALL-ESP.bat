@echo off
:: Remove EFI Spoofer from Internal ESP
:: Run as Administrator

echo.
echo   Removing HWID Spoofer from ESP...
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [FAIL] Run as Administrator!
    pause
    exit /b 1
)

:: Mount ESP
mountvol S: /s

:: Remove files
del /Q "S:\EFI\Boot\hwid_rt.efi" 2>nul
del /Q "S:\EFI\Boot\loader.efi" 2>nul

:: Remove boot entry
for /f "tokens=2 delims={}" %%a in ('bcdedit /enum firmware 2^>nul ^| findstr /C:"HWID"') do (
    bcdedit /delete {%%a} /f >nul 2>&1
)

:: Restore BCD backup if exists
if exist "S:\EFI\BCD_backup" (
    bcdedit /import S:\EFI\BCD_backup >nul 2>&1
    del /Q "S:\EFI\BCD_backup" 2>nul
)

echo [DONE] Spoofer removed from ESP
echo.

mountvol S: /d
pause
