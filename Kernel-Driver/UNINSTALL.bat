@echo off
setlocal
title HWID Spoofer v5 - Uninstall
echo.
echo  =============================================
echo    HWID Spoofer v5 - Full Uninstall
echo  =============================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    pause
    exit /b 1
)

echo  [STEP 1] Stopping boot driver...
sc stop hwidsvc >nul 2>&1
sc stop hwid_spoofer >nul 2>&1
echo  [DONE]

echo  [STEP 2] Deleting services...
sc delete hwidsvc >nul 2>&1
sc delete hwid_spoofer >nul 2>&1
echo  [DONE]

echo  [STEP 3] Removing driver files...
del "%SystemRoot%\System32\drivers\hwidsvc.sys" >nul 2>&1
del "%SystemRoot%\System32\drivers\hwid_spoofer.sys" >nul 2>&1
echo  [DONE]

echo  [STEP 4] Removing seed from registry...
reg delete "HKLM\SOFTWARE\HwidSpoof" /f >nul 2>&1
echo  [DONE]

echo  [STEP 5] Removing service registry entries...
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\hwidsvc" /f >nul 2>&1
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\hwid_spoofer" /f >nul 2>&1
echo  [DONE]

echo  [STEP 6] Disabling test signing (if enabled)...
bcdedit /set testsigning off >nul 2>&1
bcdedit /set nointegritychecks off >nul 2>&1
echo  [DONE]

echo.
echo  =============================================
echo    UNINSTALL COMPLETE
echo  =============================================
echo.
echo    Reboot untuk restore HWID ke original.
echo    (mssmbios.sys akan re-read dari hardware)
echo  =============================================
echo.
set /p REBOOT="  Reboot sekarang? (Y/N) > "
if /i "%REBOOT%"=="Y" shutdown /r /t 5 /c "HWID Spoofer - Rebooting..."
pause
