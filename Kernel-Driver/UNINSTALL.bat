@echo off
setlocal
title HWID Spoofer Driver - Uninstall
echo.
echo  =============================================
echo    HWID Spoofer - Kernel Driver Uninstall
echo  =============================================
echo.

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    pause
    exit /b 1
)

echo  [STEP 1] Stopping driver...
sc stop hwid_spoofer >nul 2>&1
echo  [DONE]

echo  [STEP 2] Deleting service...
sc delete hwid_spoofer >nul 2>&1
echo  [DONE]

echo  [STEP 3] Removing driver file...
del "%SystemRoot%\System32\drivers\hwid_spoofer.sys" >nul 2>&1
echo  [DONE]

echo  [STEP 4] Removing driver config from registry...
reg delete "HKLM\SYSTEM\CurrentControlSet\Services\hwid_spoofer" /f >nul 2>&1
echo  [DONE]

echo  [STEP 5] Disabling test signing...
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
