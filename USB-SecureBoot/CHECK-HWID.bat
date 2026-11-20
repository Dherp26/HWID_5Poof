@echo off
title HWID Checker - Verify Spoof
echo.
echo  =============================================
echo    HWID Checker - Cek apakah spoof aktif
echo  =============================================
echo.

echo  === SYSTEM (Type1) ===
for /f "skip=1 tokens=*" %%a in ('wmic csproduct get vendor 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Manufacturer : %%b
    goto :t1name
)
:t1name
for /f "skip=1 tokens=*" %%a in ('wmic csproduct get name 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Product      : %%b
    goto :t1serial
)
:t1serial
for /f "skip=1 tokens=*" %%a in ('wmic csproduct get identifyingnumber 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Serial       : %%b
    goto :t1uuid
)
:t1uuid
for /f "skip=1 tokens=*" %%a in ('wmic csproduct get uuid 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    UUID         : %%b
    goto :t2
)

:t2
echo.
echo  === BASEBOARD (Type2) ===
for /f "skip=1 tokens=*" %%a in ('wmic baseboard get manufacturer 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Manufacturer : %%b
    goto :t2name
)
:t2name
for /f "skip=1 tokens=*" %%a in ('wmic baseboard get product 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Product      : %%b
    goto :t2serial
)
:t2serial
for /f "skip=1 tokens=*" %%a in ('wmic baseboard get serialnumber 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Serial       : %%b
    goto :t3
)

:t3
echo.
echo  === CHASSIS (Type3) ===
for /f "skip=1 tokens=*" %%a in ('wmic systemenclosure get manufacturer 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Manufacturer : %%b
    goto :t3serial
)
:t3serial
for /f "skip=1 tokens=*" %%a in ('wmic systemenclosure get serialnumber 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    Serial       : %%b
    goto :bios
)

:bios
echo.
echo  === BIOS (Type0) ===
for /f "skip=1 tokens=*" %%a in ('wmic bios get smbiosbiosversion 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do echo    BIOS Version : %%b
    goto :disk
)

:disk
echo.
echo  === DISK SERIAL ===
for /f "skip=1 tokens=*" %%a in ('wmic diskdrive get serialnumber 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do if not "%%b"=="" echo    Disk         : %%b
)

echo.
echo  === NIC MAC ===
for /f "skip=1 tokens=*" %%a in ('wmic nic where "NetConnectionStatus=2" get macaddress 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do if not "%%b"=="" echo    MAC          : %%b
)

echo.
echo  === MEMORY SERIAL ===
for /f "skip=1 tokens=*" %%a in ('wmic memorychip get serialnumber 2^>nul') do (
    for /f "tokens=*" %%b in ("%%a") do if not "%%b"=="" echo    DIMM         : %%b
)

echo.
echo  === SECURE BOOT ===
for /f "tokens=3" %%a in ('reg query HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State /v UEFISecureBootEnabled 2^>nul ^| findstr UEFISecureBootEnabled') do (
    if "%%a"=="0x1" (
        echo    SecureBoot   : ON
    ) else (
        echo    SecureBoot   : OFF
    )
)

echo.
echo  =============================================
echo    Kalau serial/vendor kelihatan random
echo    berarti spoof BERHASIL.
echo.
echo    Kalau masih Lenovo / serial asli
echo    berarti spoof GAGAL.
echo  =============================================
echo.
pause
