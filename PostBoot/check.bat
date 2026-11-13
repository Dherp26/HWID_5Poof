@echo off
title HWID Spoof Checker
echo.
echo  ========================================
echo       HWID Spoof Checker v2.0
echo       Run BEFORE and AFTER spoofing
echo  ========================================
echo.

echo == SMBIOS Type 0: BIOS ==
wmic bios get serialnumber,version,manufacturer
echo.

echo == SMBIOS Type 1: System ==
wmic csproduct get uuid,identifyingnumber,name,vendor
echo.

echo == SMBIOS Type 2: Baseboard ==
wmic baseboard get serialnumber,manufacturer,product
echo.

echo == SMBIOS Type 3: Enclosure ==
wmic systemenclosure get serialnumber,assettag
echo.

echo == SMBIOS Type 4: CPU ==
wmic cpu get processorid,name
echo.

echo == SMBIOS Type 17: Memory ==
wmic memorychip get serialnumber,partnumber
echo.

echo == NIC MAC Addresses ==
getmac /v /fo list
echo.

echo == Disk Serials ==
wmic diskdrive get serialnumber,model
echo.

echo == GPU ==
wmic path win32_videocontroller get name,pnpdeviceid
echo.

echo == Registry: MachineGuid ==
reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid 2>nul
echo.

echo == Registry: HwProfileGuid ==
reg query "HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001" /v HwProfileGuid 2>nul
echo.

echo == Registry: ProductId ==
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v ProductId 2>nul
echo.

echo == Registry: InstallDate ==
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v InstallDate 2>nul
echo.

echo == Registry: BuildGUID ==
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion" /v BuildGUID 2>nul
echo.

echo == Registry: SQMClient ==
reg query "HKLM\SOFTWARE\Microsoft\SQMClient" /v MachineId 2>nul
echo.

echo == Registry: ComputerHardwareId ==
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SystemInformation" /v ComputerHardwareId 2>nul
echo.

echo == Registry: ComputerName ==
reg query "HKLM\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" /v ComputerName 2>nul
echo.

echo == Registry: SusClientId ==
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate" /v SusClientId 2>nul
echo.

echo == Registry: HardwareConfig ==
reg query "HKLM\SYSTEM\HardwareConfig" /v LastConfig 2>nul
echo.

echo == Registry: WMI Security ==
reg query "HKLM\SYSTEM\CurrentControlSet\Control\WMI\Security" /v 671a8285-4edb-4cae-99fe-69a15c48c0bc 2>nul
echo.

echo == TPM Status ==
echo (Clear TPM from BIOS or Windows Settings before spoofing)
powershell -NoProfile -Command "Get-Tpm | Select-Object TpmPresent,TpmReady,TpmEnabled" 2>nul
reg query "HKLM\SYSTEM\CurrentControlSet\Services\TPM\WMI" /v WindowsAIKHash 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Tpm" /v OwnerAuthFull 2>nul
echo.

echo  ========================================
echo       Screenshot this for comparison
echo  ========================================
echo.
pause
