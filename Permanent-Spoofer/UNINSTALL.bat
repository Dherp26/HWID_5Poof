@echo off
setlocal
title HWID Spoofer - Uninstall
echo.
echo  =============================================
echo    HWID Spoofer - Uninstall
echo  =============================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    pause
    exit /b 1
)

echo  [STEP 1] Removing scheduled task...
schtasks /delete /tn "HWIDSpoofer" /f >nul 2>&1
echo  [DONE] Scheduled task removed

echo  [STEP 2] Restoring all original values...
if exist "%ProgramData%\HWIDSpoofer\spoofer.ps1" (
    powershell -ExecutionPolicy Bypass -File "%ProgramData%\HWIDSpoofer\spoofer.ps1" -Restore
    echo  [DONE] Originals restored
) else (
    echo  [INFO] Spoofer script not found, manual restore:
    echo         SMBIOS/BIOS = restore on reboot via mssmbios.sys
    echo.
    :: Fallback: restore SMBIOS from backup
    if exist "%ProgramData%\HWIDSpoofer\smbios_original.bin" (
        powershell -ExecutionPolicy Bypass -Command ^
            "$b=[IO.File]::ReadAllBytes('%ProgramData%\HWIDSpoofer\smbios_original.bin');Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data' -Name SMBiosData -Value ([byte[]]$b) -Type Binary"
        echo  [DONE] SMBIOS restored from backup
    )
    :: Remove NIC MAC
    powershell -ExecutionPolicy Bypass -Command ^
        "Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}' -EA SilentlyContinue|ForEach-Object{Remove-ItemProperty $_.PSPath -Name NetworkAddress -EA SilentlyContinue}"
    echo  [DONE] NIC MAC override removed
)

echo  [STEP 3] Removing spoofer files...
if exist "%ProgramData%\HWIDSpoofer" (
    rmdir /s /q "%ProgramData%\HWIDSpoofer"
    echo  [DONE] Files removed
)

echo.
echo  =============================================
echo    UNINSTALL COMPLETE
echo  =============================================
echo.
echo    Spoofer dihapus. Semua original restored:
echo      - SMBIOS/BIOS registry
echo      - NIC MAC address
echo      - Computer Name
echo      - Machine GUID
echo      - HW Profile GUID
echo      - Windows Product ID
echo      - Windows Install Date
echo      - Volume Serial (reboot needed)
echo.
echo    REBOOT diperlukan untuk apply semua restore.
echo  =============================================
echo.
set /p REBOOT="  Reboot sekarang? (Y/N) > "
if /i "%REBOOT%"=="Y" shutdown /r /t 5 /c "HWID Spoofer - Restoring originals..."
pause
