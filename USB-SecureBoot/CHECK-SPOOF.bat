@echo off
setlocal enabledelayedexpansion
title HWID Spoof Verification
echo.
echo  =============================================
echo    HWID Spoof Verification
echo    Cek apakah spoof berhasil
echo  =============================================
echo.

:: Secure Boot Status
echo  [1] SECURE BOOT STATUS
echo  -----------------------------------------------
for /f "tokens=3" %%a in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State" /v UEFISecureBootEnabled 2^>nul ^| find "UEFISecureBootEnabled"') do (
    if "%%a"=="0x1" (
        echo    SecureBoot: ON [GOOD]
    ) else (
        echo    SecureBoot: OFF [Spoofed via hook?]
    )
)
echo.

:: SMBIOS Info
echo  [2] SMBIOS INFO
echo  -----------------------------------------------
for /f "tokens=2 delims==" %%a in ('wmic bios get serialnumber /value 2^>nul ^| find "SerialNumber"') do echo    BIOS Serial: %%a
for /f "tokens=2 delims==" %%a in ('wmic bios get smbiosbiosversion /value 2^>nul ^| find "SMBIOSBIOSVersion"') do echo    BIOS Version: %%a
for /f "tokens=2 delims==" %%a in ('wmic csproduct get uuid /value 2^>nul ^| find "UUID"') do echo    System UUID: %%a
for /f "tokens=2 delims==" %%a in ('wmic csproduct get name /value 2^>nul ^| find "Name"') do echo    Product: %%a
for /f "tokens=2 delims==" %%a in ('wmic csproduct get vendor /value 2^>nul ^| find "Vendor"') do echo    Vendor: %%a
for /f "tokens=2 delims==" %%a in ('wmic baseboard get serialnumber /value 2^>nul ^| find "SerialNumber"') do echo    Board Serial: %%a
for /f "tokens=2 delims==" %%a in ('wmic baseboard get manufacturer /value 2^>nul ^| find "Manufacturer"') do echo    Board Mfg: %%a
echo.

:: Disk Info
echo  [3] DISK SERIAL
echo  -----------------------------------------------
for /f "tokens=2 delims==" %%a in ('wmic diskdrive get serialnumber /value 2^>nul ^| find "SerialNumber"') do echo    Disk Serial: %%a
echo.

:: MAC Address
echo  [4] NETWORK MAC
echo  -----------------------------------------------
for /f "tokens=2 delims==" %%a in ('wmic nic where "NetEnabled=TRUE" get macaddress /value 2^>nul ^| find "MACAddress"') do echo    MAC: %%a
echo.

:: TPM Info
echo  [5] TPM STATUS
echo  -----------------------------------------------
for /f "tokens=2 delims==" %%a in ('wmic /namespace:\\root\cimv2\security\microsofttpm path win32_tpm get manufacturerversion /value 2^>nul ^| find "ManufacturerVersion"') do echo    TPM FW Version: %%a
for /f "tokens=2 delims==" %%a in ('wmic /namespace:\\root\cimv2\security\microsofttpm path win32_tpm get manufacturerid /value 2^>nul ^| find "ManufacturerId"') do echo    TPM Mfg ID: %%a
echo.

:: Machine GUID
echo  [6] MACHINE ID
echo  -----------------------------------------------
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2^>nul ^| find "MachineGuid"') do echo    MachineGuid: %%a
echo.

echo  =============================================
echo    Bandingkan dengan hasil sebelum spoof.
echo    Kalau serial/UUID/MAC berubah = spoof OK
echo    Vendor harus tetap LENOVO = realistic spoof
echo  =============================================
echo.
timeout /t 30
