param([switch]$Restore)

# HWID Spoofer - Comprehensive (Registry + Disk)
# Covers: SMBIOS, BIOS, NIC MAC, Computer Name, Machine GUID,
#         HW Profile, Volume Serial, Disk Registry, Windows IDs
# Auto-runs at boot via scheduled task (SYSTEM)

$ConfigDir = "$env:ProgramData\HWIDSpoofer"
$ConfigFile = "$ConfigDir\config.json"
$BackupFile = "$ConfigDir\backups.json"
$SmbiosBackup = "$ConfigDir\smbios_original.bin"
$LogFile = "$ConfigDir\spoofer.log"

# === HELPERS ===

function Log($msg) {
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    "$ts $msg" | Out-File $LogFile -Append -Encoding UTF8
}

function RandAlphaNum([int]$len) {
    $c = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] $len; $rng.GetBytes($b)
    -join (0..($len-1) | ForEach-Object { $c[$b[$_] % $c.Length] })
}

function RandHex([int]$len) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] ([Math]::Ceiling($len / 2)); $rng.GetBytes($b)
    (($b | ForEach-Object { $_.ToString("X2") }) -join "").Substring(0, $len)
}

function RandMAC {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] 6; $rng.GetBytes($b)
    $b[0] = ($b[0] -band 0xFE) -bor 0x02
    ($b | ForEach-Object { $_.ToString("X2") }) -join ""
}

function RandBytes([int]$count) {
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $b = New-Object byte[] $count; $rng.GetBytes($b); return $b
}

function HexToBytes([string]$hex) {
    $bytes = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) {
        $bytes[$i] = [Convert]::ToByte($hex.Substring($i * 2, 2), 16)
    }
    return $bytes
}

function HasProp($obj, $name) {
    return ($null -ne $obj -and $null -ne $obj.PSObject -and $null -ne $obj.PSObject.Properties[$name])
}

# === P/INVOKE FOR RAW DISK I/O ===

try {
    if (-not ([System.Management.Automation.PSTypeName]'DiskIO').Type) {
        Add-Type @"
using System;
using System.Runtime.InteropServices;
public class DiskIO {
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
    public static extern IntPtr CreateFile(string f, uint a, uint s,
        IntPtr z, uint d, uint g, IntPtr t);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool ReadFile(IntPtr h, byte[] b, uint n,
        out uint r, IntPtr o);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool WriteFile(IntPtr h, byte[] b, uint n,
        out uint w, IntPtr o);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool SetFilePointerEx(IntPtr h, long d,
        out long p, uint m);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool DeviceIoControl(IntPtr h, uint c,
        IntPtr i, uint ni, IntPtr o, uint no, out uint r, IntPtr ov);
    public const uint RD = 0x80000000, RW = 0xC0000000;
    public const uint SHARE = 3, OE = 3;
    public const uint LOCK = 0x00090018, UNLOCK = 0x0009001C;
    public static readonly IntPtr BAD = new IntPtr(-1);
}
"@
    }
} catch { Log "WARN: DiskIO load: $_" }

# === SMBIOS PARSING ===

function ParseSmbiosStrings([byte[]]$raw, [int]$off, [int]$hdrLen, [int]$end) {
    $map = @{}; $idx = 1; $pos = $off + $hdrLen
    while ($pos -lt $end) {
        $s = $pos
        while ($pos -lt $end -and $raw[$pos] -ne 0) { $pos++ }
        if ($pos - $s -gt 0) { $map[$idx] = @{ Start = $s; Length = $pos - $s }; $idx++ }
        $pos++
        if ($pos -ge $end -or $raw[$pos] -eq 0) { $pos++; break }
    }
    @{ Map = $map; Next = $pos }
}

function OverwriteString([byte[]]$raw, [hashtable]$info, [string]$val) {
    $b = [System.Text.Encoding]::ASCII.GetBytes($val)
    $n = [Math]::Min($b.Length, $info.Length)
    [Array]::Copy($b, 0, $raw, $info.Start, $n)
    for ($i = $n; $i -lt $info.Length; $i++) { $raw[$info.Start + $i] = $b[$i % $n] }
}

# === VOLUME SERIAL READ ===

function ReadVolumeSerial([string]$letter) {
    try {
        $h = [DiskIO]::CreateFile("\\.\${letter}:", [DiskIO]::RD, [DiskIO]::SHARE,
            [IntPtr]::Zero, [DiskIO]::OE, 0, [IntPtr]::Zero)
        if ($h -eq [DiskIO]::BAD) { return $null }
        try {
            $vbr = New-Object byte[] 512; $r = [uint32]0
            if (-not [DiskIO]::ReadFile($h, $vbr, 512, [ref]$r, [IntPtr]::Zero)) { return $null }
            $oem = [Text.Encoding]::ASCII.GetString($vbr, 3, 8).Trim()
            if ($oem -eq "NTFS") {
                return ($vbr[0x48..0x4F] | ForEach-Object { $_.ToString("X2") }) -join ""
            }
            try { $f = [Text.Encoding]::ASCII.GetString($vbr, 0x52, 5).Trim() } catch { $f = "" }
            if ($f -eq "FAT32") {
                return ($vbr[0x43..0x46] | ForEach-Object { $_.ToString("X2") }) -join ""
            }
            return $null
        } finally { [DiskIO]::CloseHandle($h) | Out-Null }
    } catch { return $null }
}

# === CONFIG GENERATION ===

function GenerateConfig {
    $cfg = @{
        type1_manufacturer = ""; type1_product = ""; type1_serial = ""
        type2_manufacturer = ""; type2_product = ""; type2_serial = ""
        type3_manufacturer = ""; type3_serial = ""
        uuid = [Guid]::NewGuid().ToString()
        nic_mac = RandMAC
        computer_name = "DESKTOP-" + (RandAlphaNum 7)
        machine_guid = [Guid]::NewGuid().ToString()
        hwprofile_guid = "{" + ([Guid]::NewGuid().ToString().ToUpper()) + "}"
        product_id = (RandHex 5) + "-" + (RandHex 5) + "-" + (RandHex 5) + "-" + (RandHex 5)
        install_date = [int](Get-Date (Get-Date).AddDays(-(Get-Random -Min 30 -Max 365)) -UFormat %s)
        volume_serials = @{}
        disk_serials = @{}
    }

    $prop = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data" -Name "SMBiosData" -EA SilentlyContinue
    if ($prop) {
        $raw = [byte[]]$prop.SMBiosData
        $tLen = [BitConverter]::ToUInt32($raw, 4)
        $off = 8; $end = 8 + $tLen
        while ($off -lt $end) {
            if ($off + 2 -gt $end) { break }
            $type = $raw[$off]; $hLen = $raw[$off + 1]
            if ($type -eq 127 -or $hLen -lt 4) { break }
            $p = ParseSmbiosStrings $raw $off $hLen $end
            $m = $p.Map
            switch ($type) {
                1 { if ($hLen -ge 8) {
                    $mi=$raw[$off+4]; $pi=$raw[$off+5]; $si=$raw[$off+7]
                    if ($mi -gt 0 -and $m[[int]$mi]) { $cfg.type1_manufacturer = RandAlphaNum $m[[int]$mi].Length }
                    if ($pi -gt 0 -and $m[[int]$pi]) { $cfg.type1_product = RandAlphaNum $m[[int]$pi].Length }
                    if ($si -gt 0 -and $m[[int]$si]) { $cfg.type1_serial = RandAlphaNum $m[[int]$si].Length }
                }}
                2 { if ($hLen -ge 8) {
                    $mi=$raw[$off+4]; $pi=$raw[$off+5]; $si=$raw[$off+7]
                    if ($mi -gt 0 -and $m[[int]$mi]) { $cfg.type2_manufacturer = RandAlphaNum $m[[int]$mi].Length }
                    if ($pi -gt 0 -and $m[[int]$pi]) { $cfg.type2_product = RandAlphaNum $m[[int]$pi].Length }
                    if ($si -gt 0 -and $m[[int]$si]) { $cfg.type2_serial = RandAlphaNum $m[[int]$si].Length }
                }}
                3 { if ($hLen -ge 8) {
                    $mi=$raw[$off+4]; $si=$raw[$off+7]
                    if ($mi -gt 0 -and $m[[int]$mi]) { $cfg.type3_manufacturer = RandAlphaNum $m[[int]$mi].Length }
                    if ($si -gt 0 -and $m[[int]$si]) { $cfg.type3_serial = RandAlphaNum $m[[int]$si].Length }
                }}
            }
            $off = $p.Next
        }
    }

    try {
        Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -EA SilentlyContinue | ForEach-Object {
            $cfg.volume_serials[$_.DeviceID.TrimEnd(':')] = RandHex 16
        }
    } catch {}

    try {
        $i = 0
        Get-WmiObject Win32_DiskDrive -EA SilentlyContinue | ForEach-Object {
            $cfg.disk_serials["$i"] = RandAlphaNum 20; $i++
        }
    } catch {}

    return $cfg
}

# === BACKUP ORIGINALS ===

function BackupOriginals {
    $bk = $null
    if (Test-Path $BackupFile) {
        try { $bk = Get-Content $BackupFile -Raw | ConvertFrom-Json } catch {}
    }
    if (-not $bk) { $bk = New-Object PSObject }
    $dirty = $false

    if (-not (HasProp $bk 'computer_name')) {
        $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -EA SilentlyContinue).ComputerName
        $bk | Add-Member -NotePropertyName computer_name -NotePropertyValue $v -Force; $dirty = $true
    }
    if (-not (HasProp $bk 'machine_guid')) {
        $v = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid -EA SilentlyContinue).MachineGuid
        $bk | Add-Member -NotePropertyName machine_guid -NotePropertyValue $v -Force; $dirty = $true
    }
    if (-not (HasProp $bk 'hwprofile_guid')) {
        $v = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001" -Name HwProfileGuid -EA SilentlyContinue).HwProfileGuid
        $bk | Add-Member -NotePropertyName hwprofile_guid -NotePropertyValue $v -Force; $dirty = $true
    }
    if (-not (HasProp $bk 'product_id')) {
        $v = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name ProductId -EA SilentlyContinue).ProductId
        $bk | Add-Member -NotePropertyName product_id -NotePropertyValue $v -Force; $dirty = $true
    }
    if (-not (HasProp $bk 'install_date')) {
        $v = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -Name InstallDate -EA SilentlyContinue).InstallDate
        $bk | Add-Member -NotePropertyName install_date -NotePropertyValue $v -Force; $dirty = $true
    }
    if (-not (HasProp $bk 'volume_serials')) {
        $vs = @{}
        try {
            Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -EA SilentlyContinue | ForEach-Object {
                $letter = $_.DeviceID.TrimEnd(':')
                $sn = ReadVolumeSerial $letter
                if ($sn) { $vs[$letter] = $sn }
            }
        } catch {}
        $bk | Add-Member -NotePropertyName volume_serials -NotePropertyValue ([PSCustomObject]$vs) -Force; $dirty = $true
    }

    if ($dirty) { $bk | ConvertTo-Json -Depth 5 | Out-File $BackupFile -Encoding UTF8; Log "Backups saved" }
}

# === APPLY FUNCTIONS ===

function ApplySmbios($cfg) {
    $prop = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data" -Name "SMBiosData" -EA SilentlyContinue
    if (-not $prop) { Log "SMBIOS: no data"; return }
    $raw = [byte[]]$prop.SMBiosData.Clone()
    $tLen = [BitConverter]::ToUInt32($raw, 4)
    $off = 8; $end = 8 + $tLen
    while ($off -lt $end) {
        if ($off + 2 -gt $end) { break }
        $type = $raw[$off]; $hLen = $raw[$off + 1]
        if ($type -eq 127 -or $hLen -lt 4) { break }
        $p = ParseSmbiosStrings $raw $off $hLen $end
        $m = $p.Map
        switch ($type) {
            1 { if ($hLen -ge 8) {
                $mi=$raw[$off+4]; $pi=$raw[$off+5]; $si=$raw[$off+7]
                if ($mi -gt 0 -and $m[[int]$mi] -and $cfg.type1_manufacturer) { OverwriteString $raw $m[[int]$mi] $cfg.type1_manufacturer }
                if ($pi -gt 0 -and $m[[int]$pi] -and $cfg.type1_product) { OverwriteString $raw $m[[int]$pi] $cfg.type1_product }
                if ($si -gt 0 -and $m[[int]$si] -and $cfg.type1_serial) { OverwriteString $raw $m[[int]$si] $cfg.type1_serial }
                if ($hLen -ge 0x18 -and $cfg.uuid) {
                    try { $gb = [Guid]::Parse($cfg.uuid).ToByteArray(); [Array]::Copy($gb, 0, $raw, $off+8, 16) } catch {}
                }
            }}
            2 { if ($hLen -ge 8) {
                $mi=$raw[$off+4]; $pi=$raw[$off+5]; $si=$raw[$off+7]
                if ($mi -gt 0 -and $m[[int]$mi] -and $cfg.type2_manufacturer) { OverwriteString $raw $m[[int]$mi] $cfg.type2_manufacturer }
                if ($pi -gt 0 -and $m[[int]$pi] -and $cfg.type2_product) { OverwriteString $raw $m[[int]$pi] $cfg.type2_product }
                if ($si -gt 0 -and $m[[int]$si] -and $cfg.type2_serial) { OverwriteString $raw $m[[int]$si] $cfg.type2_serial }
            }}
            3 { if ($hLen -ge 8) {
                $mi=$raw[$off+4]; $si=$raw[$off+7]
                if ($mi -gt 0 -and $m[[int]$mi] -and $cfg.type3_manufacturer) { OverwriteString $raw $m[[int]$mi] $cfg.type3_manufacturer }
                if ($si -gt 0 -and $m[[int]$si] -and $cfg.type3_serial) { OverwriteString $raw $m[[int]$si] $cfg.type3_serial }
            }}
        }
        $off = $p.Next
    }
    Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data" -Name "SMBiosData" -Value ([byte[]]$raw) -Type Binary
    Log "SMBIOS patched"
}

function ApplyBiosReg($cfg) {
    $p = "HKLM:\HARDWARE\DESCRIPTION\System\BIOS"
    if (-not (Test-Path $p)) { return }
    $map = @{
        SystemManufacturer = $cfg.type1_manufacturer
        SystemProductName = $cfg.type1_product
        BaseBoardManufacturer = $cfg.type2_manufacturer
        BaseBoardProduct = $cfg.type2_product
    }
    foreach ($k in $map.Keys) {
        if ($map[$k]) { Set-ItemProperty $p -Name $k -Value $map[$k] -EA SilentlyContinue }
    }
    Log "BIOS registry patched"
}

function ApplyNicMac($mac) {
    if (-not $mac) { return }
    $base = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    $adapters = Get-NetAdapter -EA SilentlyContinue | Where-Object { $_.Status -eq "Up" -and $_.InterfaceType -eq 6 }
    foreach ($a in $adapters) {
        try {
            Get-ChildItem $base -EA SilentlyContinue | ForEach-Object {
                $desc = (Get-ItemProperty $_.PSPath -Name DriverDesc -EA SilentlyContinue).DriverDesc
                if ($desc -eq $a.InterfaceDescription) {
                    Set-ItemProperty $_.PSPath -Name NetworkAddress -Value $mac
                    Log "NIC $($a.Name) -> $mac"
                }
            }
        } catch { Log "NIC error: $_" }
    }
    $adapters | ForEach-Object {
        Restart-NetAdapter -Name $_.Name -Confirm:$false -EA SilentlyContinue
    }
}

function ApplyComputerName($name) {
    if (-not $name) { return }
    try {
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName" -Name ComputerName -Value $name -EA Stop
        $ap = "HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName"
        if (Test-Path $ap) { Set-ItemProperty $ap -Name ComputerName -Value $name -EA SilentlyContinue }
        $tp = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
        if (Test-Path $tp) {
            Set-ItemProperty $tp -Name Hostname -Value $name -EA SilentlyContinue
            Set-ItemProperty $tp -Name "NV Hostname" -Value $name -EA SilentlyContinue
        }
        Log "ComputerName -> $name"
    } catch { Log "ComputerName error: $_" }
}

function ApplyMachineGUID($guid) {
    if (-not $guid) { return }
    try {
        Set-ItemProperty "HKLM:\SOFTWARE\Microsoft\Cryptography" -Name MachineGuid -Value $guid -EA Stop
        Log "MachineGuid -> $guid"
    } catch { Log "MachineGuid error: $_" }
}

function ApplyHWProfile($guid) {
    if (-not $guid) { return }
    $p = "HKLM:\SYSTEM\CurrentControlSet\Control\IDConfigDB\Hardware Profiles\0001"
    if (Test-Path $p) {
        Set-ItemProperty $p -Name HwProfileGuid -Value $guid -EA SilentlyContinue
        Log "HwProfile -> $guid"
    }
}

function ApplyWindowsIds($cfg) {
    $p = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    if (HasProp $cfg 'product_id') {
        Set-ItemProperty $p -Name ProductId -Value $cfg.product_id -EA SilentlyContinue
        Log "ProductId -> $($cfg.product_id)"
    }
    if (HasProp $cfg 'install_date') {
        Set-ItemProperty $p -Name InstallDate -Value ([int]$cfg.install_date) -Type DWord -EA SilentlyContinue
        Log "InstallDate spoofed"
    }
}

function ApplyVolumeSerials($serials) {
    if (-not $serials) { return }
    $serials.PSObject.Properties | ForEach-Object {
        $drive = $_.Name; $hex = "$($_.Value)"
        if (-not $hex -or $hex.Length -lt 8) { return }
        try {
            $h = [DiskIO]::CreateFile("\\.\${drive}:", [DiskIO]::RW, [DiskIO]::SHARE,
                [IntPtr]::Zero, [DiskIO]::OE, 0, [IntPtr]::Zero)
            if ($h -eq [DiskIO]::BAD) { Log "Vol ${drive}: open fail"; return }
            try {
                $ret = [uint32]0
                [DiskIO]::DeviceIoControl($h, [DiskIO]::LOCK,
                    [IntPtr]::Zero, 0, [IntPtr]::Zero, 0, [ref]$ret, [IntPtr]::Zero) | Out-Null

                $vbr = New-Object byte[] 512; $nr = [uint32]0
                if (-not [DiskIO]::ReadFile($h, $vbr, 512, [ref]$nr, [IntPtr]::Zero)) {
                    Log "Vol ${drive}: read fail"; return
                }

                $oem = [Text.Encoding]::ASCII.GetString($vbr, 3, 8).Trim()
                $offset = -1; $len = 0
                if ($oem -eq "NTFS") {
                    $offset = 0x48; $len = [Math]::Min(8, [int]($hex.Length / 2))
                } else {
                    try { $f = [Text.Encoding]::ASCII.GetString($vbr, 0x52, 5).Trim() } catch { $f = "" }
                    if ($f -eq "FAT32") { $offset = 0x43; $len = [Math]::Min(4, [int]($hex.Length / 2)) }
                }

                if ($offset -lt 0) { Log "Vol ${drive}: unknown FS ($oem)"; return }

                $bytes = HexToBytes ($hex.Substring(0, $len * 2))
                [Array]::Copy($bytes, 0, $vbr, $offset, $len)

                $np = 0L
                [DiskIO]::SetFilePointerEx($h, 0, [ref]$np, 0) | Out-Null
                $nw = [uint32]0
                if ([DiskIO]::WriteFile($h, $vbr, 512, [ref]$nw, [IntPtr]::Zero)) {
                    Log "Vol ${drive}: serial -> $($hex.Substring(0, $len * 2))"
                } else { Log "Vol ${drive}: write fail (err $([Runtime.InteropServices.Marshal]::GetLastWin32Error()))" }

                [DiskIO]::DeviceIoControl($h, [DiskIO]::UNLOCK,
                    [IntPtr]::Zero, 0, [IntPtr]::Zero, 0, [ref]$ret, [IntPtr]::Zero) | Out-Null
            } finally { [DiskIO]::CloseHandle($h) | Out-Null }
        } catch { Log "Vol ${drive}: error $_" }
    }
}

function ApplyDiskRegistry($serials) {
    if (-not $serials) { return }
    $base = "HKLM:\HARDWARE\DEVICEMAP\Scsi"
    if (-not (Test-Path $base)) { return }
    $idx = 0
    Get-ChildItem $base -EA SilentlyContinue | ForEach-Object {
        Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object {
            Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object {
                Get-ChildItem $_.PSPath -EA SilentlyContinue | ForEach-Object {
                    $sn = (Get-ItemProperty $_.PSPath -Name SerialNumber -EA SilentlyContinue).SerialNumber
                    if ($sn) {
                        $key = "$idx"; $newSn = $null
                        $serials.PSObject.Properties | Where-Object { $_.Name -eq $key } |
                            ForEach-Object { $newSn = $_.Value }
                        if ($newSn) {
                            Set-ItemProperty $_.PSPath -Name SerialNumber -Value "  $newSn" -EA SilentlyContinue
                            Set-ItemProperty $_.PSPath -Name Identifier -Value "  $newSn" -EA SilentlyContinue
                            Log "Disk $idx SCSI -> $newSn"
                        }
                        $idx++
                    }
                }
            }
        }
    }
}

# === MAIN ===

if (-not (Test-Path $ConfigDir)) { New-Item $ConfigDir -ItemType Directory -Force | Out-Null }

# --- RESTORE MODE ---
if ($Restore) {
    Log "=== Restoring originals ==="

    if (Test-Path $SmbiosBackup) {
        $orig = [IO.File]::ReadAllBytes($SmbiosBackup)
        Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data" -Name SMBiosData -Value ([byte[]]$orig) -Type Binary
        Log "SMBIOS restored"
    }

    $nicBase = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}"
    Get-ChildItem $nicBase -EA SilentlyContinue | ForEach-Object {
        Remove-ItemProperty $_.PSPath -Name NetworkAddress -EA SilentlyContinue
    }
    Log "NIC MAC removed"

    if (Test-Path $BackupFile) {
        $bk = Get-Content $BackupFile -Raw | ConvertFrom-Json

        if (HasProp $bk 'computer_name') { ApplyComputerName $bk.computer_name }
        if (HasProp $bk 'machine_guid') { ApplyMachineGUID $bk.machine_guid }
        if (HasProp $bk 'hwprofile_guid') { ApplyHWProfile $bk.hwprofile_guid }

        $ntPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        if (HasProp $bk 'product_id') {
            Set-ItemProperty $ntPath -Name ProductId -Value $bk.product_id -EA SilentlyContinue
            Log "ProductId restored"
        }
        if (HasProp $bk 'install_date') {
            Set-ItemProperty $ntPath -Name InstallDate -Value ([int]$bk.install_date) -Type DWord -EA SilentlyContinue
            Log "InstallDate restored"
        }
        if (HasProp $bk 'volume_serials') {
            ApplyVolumeSerials $bk.volume_serials
            Log "Volume serials restored (reboot needed)"
        }
    }

    Log "=== Restore done ==="
    exit
}

# --- SPOOF MODE ---
Log "=== Spoofer starting ==="

if (-not (Test-Path $SmbiosBackup)) {
    $orig = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\mssmbios\Data" -Name SMBiosData -EA SilentlyContinue
    if ($orig) { [IO.File]::WriteAllBytes($SmbiosBackup, [byte[]]$orig.SMBiosData); Log "SMBIOS backed up" }
}
BackupOriginals

if (Test-Path $ConfigFile) {
    $cfg = Get-Content $ConfigFile -Raw | ConvertFrom-Json
    Log "Config loaded"

    $dirty = $false
    $newFields = @(
        @{n='computer_name'; v={"DESKTOP-" + (RandAlphaNum 7)}},
        @{n='machine_guid'; v={[Guid]::NewGuid().ToString()}},
        @{n='hwprofile_guid'; v={"{" + ([Guid]::NewGuid().ToString().ToUpper()) + "}"}},
        @{n='product_id'; v={(RandHex 5)+"-"+(RandHex 5)+"-"+(RandHex 5)+"-"+(RandHex 5)}},
        @{n='install_date'; v={[int](Get-Date (Get-Date).AddDays(-(Get-Random -Min 30 -Max 365)) -UFormat %s)}}
    )
    foreach ($f in $newFields) {
        if (-not (HasProp $cfg $f.n)) {
            $cfg | Add-Member -NotePropertyName $f.n -NotePropertyValue (& $f.v) -Force; $dirty = $true
        }
    }
    if (-not (HasProp $cfg 'volume_serials')) {
        $vs = @{}
        Get-WmiObject Win32_LogicalDisk -Filter "DriveType=3" -EA SilentlyContinue | ForEach-Object {
            $vs[$_.DeviceID.TrimEnd(':')] = RandHex 16
        }
        $cfg | Add-Member -NotePropertyName volume_serials -NotePropertyValue ([PSCustomObject]$vs) -Force; $dirty = $true
    }
    if (-not (HasProp $cfg 'disk_serials')) {
        $ds = @{}; $i = 0
        Get-WmiObject Win32_DiskDrive -EA SilentlyContinue | ForEach-Object { $ds["$i"] = RandAlphaNum 20; $i++ }
        $cfg | Add-Member -NotePropertyName disk_serials -NotePropertyValue ([PSCustomObject]$ds) -Force; $dirty = $true
    }
    if ($dirty) { $cfg | ConvertTo-Json -Depth 5 | Out-File $ConfigFile -Encoding UTF8; Log "Config migrated" }
} else {
    Log "Generating new config..."
    $h = GenerateConfig
    if (-not $h) { Log "FATAL: config gen failed"; exit 1 }
    $cfg = [PSCustomObject]$h
    $cfg | ConvertTo-Json -Depth 5 | Out-File $ConfigFile -Encoding UTF8
    Log "Config saved"
}

ApplySmbios $cfg
ApplyBiosReg $cfg
ApplyNicMac $cfg.nic_mac
ApplyComputerName $cfg.computer_name
ApplyMachineGUID $cfg.machine_guid
ApplyHWProfile $cfg.hwprofile_guid
ApplyWindowsIds $cfg
ApplyVolumeSerials $cfg.volume_serials
ApplyDiskRegistry $cfg.disk_serials

Log "=== Spoofer done ==="
