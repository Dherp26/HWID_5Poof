@echo off
setlocal enabledelayedexpansion
title HWID Spoofer - Uninstall from Internal EFI
echo.
echo  =============================================
echo    HWID Spoofer - Uninstall (Internal EFI)
echo  =============================================
echo.

:: Check admin
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Harus run sebagai Administrator!
    echo          Right-click ^> Run as administrator
    echo.
    pause
    exit /b 1
)

:: Mount EFI partition
echo  [STEP 1] Mounting EFI partition...
set "EFIDRIVE="
for %%L in (S T U V W) do (
    mountvol %%L: /s >nul 2>&1
    if !errorlevel! equ 0 (
        set "EFIDRIVE=%%L:"
        goto :mounted
    )
)
echo  [ERROR] Gagal mount EFI partition!
pause
exit /b 1

:mounted
echo  [OK] EFI partition mounted at %EFIDRIVE%
echo.

:: Check if spoofer is installed
if not exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" (
    echo  [INFO] Spoofer tidak ter-install (no backup found).
    echo         Tidak perlu uninstall.
    mountvol %EFIDRIVE% /d >nul 2>&1
    pause
    exit /b 0
)

:: Restore original bootmgfw.efi
echo  [STEP 2] Restoring Windows Boot Manager...
copy /Y "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw.efi" >nul
if %errorlevel% neq 0 (
    echo  [ERROR] Gagal restore bootmgfw.efi!
    echo          JANGAN REBOOT sebelum ini fixed.
    mountvol %EFIDRIVE% /d >nul 2>&1
    pause
    exit /b 1
)
echo  [DONE] Original bootmgfw.efi restored

:: Remove spoofer files
echo  [STEP 3] Removing spoofer files...
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" (
    del "%EFIDRIVE%\EFI\Microsoft\Boot\bootmgfw_original.efi" >nul 2>&1
    echo  [DONE] bootmgfw_original.efi removed
)
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\loader.efi" (
    del "%EFIDRIVE%\EFI\Microsoft\Boot\loader.efi" >nul 2>&1
    echo  [DONE] loader.efi removed
)
if exist "%EFIDRIVE%\EFI\Microsoft\Boot\HashTool.efi" (
    del "%EFIDRIVE%\EFI\Microsoft\Boot\HashTool.efi" >nul 2>&1
    echo  [DONE] HashTool.efi removed
)

:: Unmount
mountvol %EFIDRIVE% /d >nul 2>&1

echo.
echo  =============================================
echo    UNINSTALL COMPLETE
echo  =============================================
echo.
echo    Windows Boot Manager sudah di-restore.
echo    Reboot berikutnya = boot normal, tanpa spoof.
echo.
echo    Original HWIDs akan kembali setelah reboot.
echo  =============================================
echo.
pause
