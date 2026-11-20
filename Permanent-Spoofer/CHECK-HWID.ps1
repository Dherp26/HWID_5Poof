# HWID Checker - Comprehensive (Confinez-style)
# Shows all hardware identifiers that anti-cheats may check

$Host.UI.RawUI.WindowTitle = "HWID Checker"
Write-Host ""
Write-Host "  =============================================" -ForegroundColor Cyan
Write-Host "    HWID CHECKER - Comprehensive" -ForegroundColor Cyan
Write-Host "  =============================================" -ForegroundColor Cyan

# MOTHERBOARD
Write-Host ""
Write-Host " MOTHERBOARD" -ForegroundColor Green
$mb = Get-WmiObject Win32_BaseBoard -EA SilentlyContinue
if ($mb) {
    Write-Host " Manufacturer       Product             SerialNumber        Version"
    Write-Host " $($mb.Manufacturer.PadRight(18)) $($mb.Product.PadRight(19)) $($mb.SerialNumber.PadRight(19)) $($mb.Version)"
} else { Write-Host " No Instance(s) Available." }

# BIOS
Write-Host ""
Write-Host " BIOS" -ForegroundColor Green
$bios = Get-WmiObject Win32_BIOS -EA SilentlyContinue
if ($bios) {
    Write-Host " Manufacturer   ReleaseDate          SerialNumber         SMBIOSBIOSVersion    Version"
    $rd = if ($bios.ReleaseDate) { $bios.ReleaseDate.Substring(0,8) } else { "N/A" }
    Write-Host " $($bios.Manufacturer.PadRight(14)) $($rd.PadRight(20)) $($bios.SerialNumber.PadRight(20)) $($bios.SMBIOSBIOSVersion.PadRight(20)) $($bios.Version)"
} else { Write-Host " No Instance(s) Available." }

# RAM
Write-Host ""
Write-Host " RAM" -ForegroundColor Green
$ram = Get-WmiObject Win32_PhysicalMemory -EA SilentlyContinue
if ($ram) {
    Write-Host " BankLabel       Capacity    Manufacturer         SerialNumber"
    foreach ($r in $ram) {
        $cap = "$([Math]::Round($r.Capacity / 1GB))GB"
        $bank = if ($r.BankLabel) { $r.BankLabel } else { "N/A" }
        $mfr = if ($r.Manufacturer) { $r.Manufacturer } else { "N/A" }
        $sn = if ($r.SerialNumber) { $r.SerialNumber } else { "N/A" }
        Write-Host " $($bank.PadRight(16)) $($cap.PadRight(11)) $($mfr.PadRight(20)) $sn"
    }
} else { Write-Host " No Instance(s) Available." }

# MAC
Write-Host ""
Write-Host " MAC" -ForegroundColor Green
Write-Host " Description                              MACAddress"
Get-WmiObject Win32_NetworkAdapter -EA SilentlyContinue | Where-Object { $_.MACAddress } | ForEach-Object {
    $desc = if ($_.Description.Length -gt 40) { $_.Description.Substring(0,37) + "..." } else { $_.Description }
    Write-Host " $($desc.PadRight(41)) $($_.MACAddress)"
}

# GPU
Write-Host ""
Write-Host " GPU" -ForegroundColor Green
$gpus = Get-WmiObject Win32_VideoController -EA SilentlyContinue
$nv = $gpus | Where-Object { $_.Name -match "NVIDIA" }
if ($nv) { Write-Host " NVIDIA GPU detected:" -ForegroundColor Yellow }
Write-Host " Description               PNPDeviceID"
foreach ($g in $gpus) {
    $desc = if ($g.Description.Length -gt 25) { $g.Description.Substring(0,22) + "..." } else { $g.Description }
    Write-Host " $($desc.PadRight(26)) $($g.PNPDeviceID)"
}

# CPU
Write-Host ""
Write-Host " CPU" -ForegroundColor Green
Write-Host " Caption                                  Name                              ProcessorId        SocketDesignation"
Get-WmiObject Win32_Processor -EA SilentlyContinue | ForEach-Object {
    $cap = if ($_.Caption.Length -gt 40) { $_.Caption.Substring(0,37) + "..." } else { $_.Caption }
    $name = if ($_.Name.Length -gt 33) { $_.Name.Substring(0,30) + "..." } else { $_.Name }
    Write-Host " $($cap.PadRight(41)) $($name.PadRight(33)) $($_.ProcessorId.PadRight(18)) $($_.SocketDesignation)"
}

# HARD DRIVES
Write-Host ""
Write-Host " HARD DRIVES" -ForegroundColor Green
Write-Host " Name  VolumeSerialNumber"
Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -EA SilentlyContinue | ForEach-Object {
    Write-Host " $($_.DeviceID)    $($_.VolumeSerialNumber)"
}
Write-Host ""
Write-Host " Model                                          Name              SerialNumber"
Get-WmiObject Win32_DiskDrive -EA SilentlyContinue | ForEach-Object {
    $model = if ($_.Model.Length -gt 46) { $_.Model.Substring(0,43) + "..." } else { $_.Model }
    $sn = if ($_.SerialNumber) { $_.SerialNumber.Trim() } else { "N/A" }
    Write-Host " $($model.PadRight(47)) $($_.Name.PadRight(17)) $sn"
}

# WINDOWS
Write-Host ""
Write-Host " WINDOWS" -ForegroundColor Green
$os = Get-WmiObject Win32_OperatingSystem -EA SilentlyContinue
Write-Host " Caption                          CSName            SerialNumber"
if ($os) {
    $cap = if ($os.Caption.Length -gt 32) { $os.Caption.Substring(0,29) + "..." } else { $os.Caption }
    Write-Host " $($cap.PadRight(33)) $($os.CSName.PadRight(17)) $($os.SerialNumber)"
}
Write-Host ""
Write-Host " PrimaryOwnerName"
if ($os) { Write-Host " $($os.PrimaryOwnerName)" }

# MACHINE IDs (extra - important for anti-cheat)
Write-Host ""
Write-Host " MACHINE IDs" -ForegroundColor Green
$mg = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid -EA SilentlyContinue).MachineGuid
$hp = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001" -Name HwProfileGuid -EA SilentlyContinue).HwProfileGuid
$pi = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name ProductId -EA SilentlyContinue).ProductId
$id = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name InstallDate -EA SilentlyContinue).InstallDate
Write-Host " MachineGuid     : $mg"
Write-Host " HwProfileGuid   : $hp"
Write-Host " ProductId       : $pi"
Write-Host " InstallDate     : $id"

# SECURE BOOT
Write-Host ""
Write-Host " SECURE BOOT" -ForegroundColor Green
try {
    $sb = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State" -Name UEFISecureBootEnabled -EA Stop).UEFISecureBootEnabled
    if ($sb -eq 1) { Write-Host " SecureBoot      : ON" -ForegroundColor Green }
    else { Write-Host " SecureBoot      : OFF" -ForegroundColor Red }
} catch { Write-Host " SecureBoot      : N/A" }

# TPM
try {
    $tpm = Get-WmiObject -Namespace "root\cimv2\Security\MicrosoftTpm" -Class Win32_Tpm -EA SilentlyContinue
    if ($tpm) {
        Write-Host " TPM             : $($tpm.SpecVersion)" -ForegroundColor Green
    } else { Write-Host " TPM             : Not found" -ForegroundColor Red }
} catch { Write-Host " TPM             : N/A" }

# SPOOF STATUS
Write-Host ""
Write-Host " =============================================" -ForegroundColor DarkGray
$cfgPath = "$env:ProgramData\HWIDSpoofer\config.json"
if (Test-Path $cfgPath) {
    Write-Host "   Spoofer config FOUND" -ForegroundColor Green
    Write-Host "   Random/garbled values = spoof ACTIVE" -ForegroundColor Green
} else {
    Write-Host "   Spoofer config NOT FOUND" -ForegroundColor Yellow
    Write-Host "   Values shown are ORIGINAL hardware" -ForegroundColor Yellow
}
Write-Host ""
Write-Host "   GPU PNPDeviceID & CPU ProcessorId" -ForegroundColor DarkGray
Write-Host "   are hardware model IDs (not unique serials)" -ForegroundColor DarkGray
Write-Host "   and cannot be spoofed at OS level." -ForegroundColor DarkGray
Write-Host " =============================================" -ForegroundColor DarkGray
Write-Host ""
Read-Host "  Press Enter to exit"
