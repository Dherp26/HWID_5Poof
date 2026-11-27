# ============================================================
# PROCMON CSV ANALYZER
# Parse hasil capture ProcMon dan extract info spoofer
# Usage: .\analyze-procmon.ps1 [-CsvPath "path\to\file.csv"]
# ============================================================

param(
    [string]$CsvPath
)

$ErrorActionPreference = "Continue"

# Find CSV
if (-not $CsvPath) {
    $latest = Get-ChildItem "$PSScriptRoot\intercept-output\*.csv" -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($latest) {
        $CsvPath = $latest.FullName
    } else {
        Write-Host "[!] Tidak ada CSV ditemukan di intercept-output\" -ForegroundColor Red
        Write-Host "    Jalankan procmon-intercept.bat dulu"
        exit 1
    }
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  PROCMON ANALYSIS - Spoofer Behavior" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  CSV: $CsvPath"
Write-Host ""

$csv = Import-Csv $CsvPath

# ---- 1. DRIVER FILES ----
Write-Host "=== DRIVER FILES (.sys) ===" -ForegroundColor Yellow
$drivers = $csv | Where-Object {
    $_.Path -like "*.sys" -and
    ($_.Operation -eq "CreateFile" -or $_.Operation -eq "WriteFile" -or $_.Operation -eq "CloseFile")
}
$driverPaths = $drivers | Select-Object -ExpandProperty Path -Unique
foreach ($d in $driverPaths) {
    $proc = ($drivers | Where-Object { $_.Path -eq $d } | Select-Object -First 1)."Process Name"
    Write-Host "  [DRIVER] $d" -ForegroundColor Green
    Write-Host "           by: $proc"
}
Write-Host ""

# ---- 2. SERVICE CREATION (sc create / registry) ----
Write-Host "=== SERVICE CREATION ===" -ForegroundColor Yellow
$services = $csv | Where-Object {
    $_.Path -like "*\Services\*" -and
    ($_.Operation -eq "RegSetValue" -or $_.Operation -eq "RegCreateKey")
}
$svcNames = $services | ForEach-Object {
    if ($_.Path -match "Services\\([^\\]+)") { $Matches[1] }
} | Sort-Object -Unique

foreach ($svc in $svcNames) {
    $svcEntries = $services | Where-Object { $_.Path -like "*\Services\$svc\*" }
    $imagePath = ($svcEntries | Where-Object { $_.Path -like "*ImagePath*" } | Select-Object -First 1).Detail
    $startType = ($svcEntries | Where-Object { $_.Path -like "*Start*" } | Select-Object -First 1).Detail
    $svcType   = ($svcEntries | Where-Object { $_.Path -like "*Type*" } | Select-Object -First 1).Detail

    Write-Host "  [SERVICE] $svc" -ForegroundColor Green
    if ($imagePath) { Write-Host "    ImagePath : $imagePath" }
    if ($startType) { Write-Host "    Start     : $startType (0=Boot,1=System,2=Auto,3=Manual)" }
    if ($svcType)   { Write-Host "    Type      : $svcType (1=Kernel,2=FileSystem)" }
}
Write-Host ""

# ---- 3. PROCESS CREATION ----
Write-Host "=== PROCESSES CREATED ===" -ForegroundColor Yellow
$procs = $csv | Where-Object { $_.Operation -eq "Process Create" }
foreach ($p in $procs) {
    Write-Host "  [PROC] $($p.Path)" -ForegroundColor Green
    Write-Host "         by: $($p.'Process Name') (PID $($p.PID))"
}
Write-Host ""

# ---- 4. DRIVER LOADING (Load Image .sys) ----
Write-Host "=== DRIVER LOADED ===" -ForegroundColor Yellow
$loaded = $csv | Where-Object {
    $_.Operation -eq "Load Image" -and $_.Path -like "*.sys"
}
foreach ($l in $loaded) {
    Write-Host "  [LOAD] $($l.Path)" -ForegroundColor Green
    Write-Host "         by: $($l.'Process Name')"
}
Write-Host ""

# ---- 5. HWID-RELATED REGISTRY ----
Write-Host "=== HWID REGISTRY WRITES ===" -ForegroundColor Yellow
$hwid = $csv | Where-Object {
    $_.Operation -eq "RegSetValue" -and (
        $_.Path -like "*SystemInformation*" -or
        $_.Path -like "*HardwareConfig*" -or
        $_.Path -like "*SMBIOS*" -or
        $_.Path -like "*SecureBoot*" -or
        $_.Path -like "*NetworkAddress*" -or
        $_.Path -like "*Disk*Serial*" -or
        $_.Path -like "*EFI*" -or
        $_.Path -like "*TPM*" -or
        $_.Path -like "*MachineGuid*" -or
        $_.Path -like "*MachineId*" -or
        $_.Path -like "*ProductId*" -or
        $_.Path -like "*InstallDate*" -or
        $_.Path -like "*HwProfileGuid*"
    )
}
foreach ($h in $hwid) {
    Write-Host "  [REG] $($h.Path)" -ForegroundColor Green
    Write-Host "        $($h.Detail)"
    Write-Host "        by: $($h.'Process Name')"
}
Write-Host ""

# ---- 6. DeviceIoControl (IOCTL ke driver) ----
Write-Host "=== DEVICE IOCTL ===" -ForegroundColor Yellow
$ioctl = $csv | Where-Object { $_.Operation -eq "DeviceIoControl" }
$ioctlTargets = $ioctl | Select-Object -ExpandProperty Path -Unique
foreach ($t in $ioctlTargets) {
    $count = ($ioctl | Where-Object { $_.Path -eq $t }).Count
    $proc = ($ioctl | Where-Object { $_.Path -eq $t } | Select-Object -First 1)."Process Name"
    Write-Host "  [IOCTL] $t (${count}x)" -ForegroundColor Green
    Write-Host "          by: $proc"
}
Write-Host ""

# ---- 7. TEMP/APPDATA FILE DROPS ----
Write-Host "=== FILE DROPS (Temp/AppData) ===" -ForegroundColor Yellow
$drops = $csv | Where-Object {
    ($_.Path -like "*\Temp\*" -or $_.Path -like "*\AppData\*") -and
    $_.Operation -eq "CreateFile" -and
    $_.Result -eq "SUCCESS" -and
    ($_.Path -like "*.sys" -or $_.Path -like "*.dll" -or $_.Path -like "*.exe" -or $_.Path -like "*.bin")
}
foreach ($d in $drops) {
    Write-Host "  [DROP] $($d.Path)" -ForegroundColor Green
    Write-Host "         by: $($d.'Process Name')"
}
Write-Host ""

# ---- 8. NETWORK CONNECTIONS ----
Write-Host "=== NETWORK (TCP Connect) ===" -ForegroundColor Yellow
$net = $csv | Where-Object {
    $_.Operation -like "TCP*" -or $_.Operation -like "UDP*"
}
$netTargets = $net | Select-Object -ExpandProperty Path -Unique
foreach ($n in $netTargets) {
    $proc = ($net | Where-Object { $_.Path -eq $n } | Select-Object -First 1)."Process Name"
    Write-Host "  [NET] $n" -ForegroundColor Green
    Write-Host "        by: $proc"
}
Write-Host ""

# ---- SUMMARY ----
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  SUMMARY" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  Total events    : $($csv.Count)"
Write-Host "  Driver files    : $($driverPaths.Count)"
Write-Host "  Services created: $($svcNames.Count)"
Write-Host "  Processes       : $($procs.Count)"
Write-Host "  HWID reg writes : $($hwid.Count)"
Write-Host "  File drops      : $($drops.Count)"
Write-Host ""

# ---- TIMELINE ----
Write-Host "=== TIMELINE (key events) ===" -ForegroundColor Yellow
$timeline = @()
$timeline += $procs | ForEach-Object { [PSCustomObject]@{Time=$_.'Time of Day'; Event="PROC CREATE"; Detail=$_.Path; Process=$_.'Process Name'} }
$timeline += ($csv | Where-Object { $_.Operation -eq "Load Image" -and $_.Path -like "*.sys" }) |
    ForEach-Object { [PSCustomObject]@{Time=$_.'Time of Day'; Event="DRIVER LOAD"; Detail=$_.Path; Process=$_.'Process Name'} }
$timeline += ($services | Where-Object { $_.Path -like "*ImagePath*" }) |
    ForEach-Object { [PSCustomObject]@{Time=$_.'Time of Day'; Event="SVC CREATE"; Detail=$_.Detail; Process=$_.'Process Name'} }

$timeline | Sort-Object Time | ForEach-Object {
    Write-Host "  $($_.Time) [$($_.Event)] $($_.Detail)" -ForegroundColor Gray
}
Write-Host ""
