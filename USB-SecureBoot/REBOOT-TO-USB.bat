@echo off
title Reboot ke USB (No Keyboard Needed)
echo.
echo  =============================================
echo    Reboot ke Boot Menu / USB
echo  =============================================
echo.
echo  Ini akan restart PC ke firmware boot menu.
echo  Pilih USB drive dari sana.
echo.
echo  Restart dalam 5 detik...
echo.
echo  (Kalau keyboard rusak, bisa pilih USB dari
echo   touchscreen BIOS atau gunakan USB keyboard)
echo.
timeout /t 5

:: Method 1: Reboot to firmware settings (UEFI)
:: This opens the firmware/BIOS boot menu
shutdown /r /fw /t 0
