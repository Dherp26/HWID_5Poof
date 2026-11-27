# ============================================================
# DRIVER INTERCEPT & COPY
# Monitor filesystem untuk .sys files baru dan langsung copy
# sebelum spoofer menghapusnya
#
# Jalankan SEBELUM menjalankan spoofer target
# Usage: powershell -ExecutionPolicy Bypass -File intercept-driver.ps1
# ============================================================

param(
    [string]$OutputDir = "$PSScriptRoot\intercepted-drivers",
    [string[]]$WatchPaths = @(
        "$env:TEMP",
        "$env:LOCALAPPDATA\Temp",
        "$env:APPDATA",
        "$env:LOCALAPPDATA",
        "$env:WINDIR\Temp",
        "$env:SYSTEMROOT\System32\drivers",
        "$env:USERPROFILE\Downloads",
        "$env:USERPROFILE\Desktop",
        "C:\ProgramData"
    ),
    [switch]$IncludeAllDrives
)

$ErrorActionPreference = "Continue"

# Check admin
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Write-Host "[!] HARUS RUN AS ADMINISTRATOR untuk intercept drivers" -ForegroundColor Red
    Write-Host "    Klik kanan PowerShell > Run as administrator"
    exit 1
}

if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$logFile = "$OutputDir\intercept_$timestamp.log"

function Log($msg) {
    $line = "$(Get-Date -Format 'HH:mm:ss.fff') $msg"
    Write-Host $line
    Add-Content -Path $logFile -Value $line
}

Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  DRIVER INTERCEPT - Copy .sys sebelum dihapus" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Output dir: $OutputDir" -ForegroundColor Green
Write-Host "  Log file  : $logFile"
Write-Host ""

# ============================================================
# METHOD 1: FileSystemWatcher (realtime monitoring)
# ============================================================
Log "[*] Setting up FileSystemWatchers..."

$watchers = @()
$watchExts = @("*.sys", "*.dll", "*.exe", "*.bin", "*.dat")

foreach ($watchPath in $WatchPaths) {
    if (-not (Test-Path $watchPath)) { continue }

    foreach ($ext in $watchExts) {
        try {
            $watcher = New-Object System.IO.FileSystemWatcher
            $watcher.Path = $watchPath
            $watcher.Filter = $ext
            $watcher.IncludeSubdirectories = $true
            $watcher.EnableRaisingEvents = $true
            $watcher.NotifyFilter = [System.IO.NotifyFilters]::FileName -bor
                                    [System.IO.NotifyFilters]::LastWrite -bor
                                    [System.IO.NotifyFilters]::CreationTime

            $action = {
                $path = $Event.SourceEventArgs.FullPath
                $name = $Event.SourceEventArgs.Name
                $changeType = $Event.SourceEventArgs.ChangeType
                $outDir = $Event.MessageData.OutputDir
                $logPath = $Event.MessageData.LogFile

                $line = "$(Get-Date -Format 'HH:mm:ss.fff') [DETECT] $changeType : $path"
                Write-Host $line -ForegroundColor Yellow
                Add-Content -Path $logPath -Value $line

                if ($changeType -eq "Created" -or $changeType -eq "Changed") {
                    Start-Sleep -Milliseconds 500

                    if (Test-Path $path) {
                        try {
                            $size = (Get-Item $path).Length
                            $hash = (Get-FileHash $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash
                            $safeName = "$($name -replace '[\\/:*?"<>|]','_')_$(Get-Date -Format 'HHmmss')"
                            $dest = Join-Path $outDir $safeName

                            Copy-Item -Path $path -Destination $dest -Force
                            $info = "$(Get-Date -Format 'HH:mm:ss.fff') [COPIED] $path -> $dest (${size} bytes, SHA256: $hash)"
                            Write-Host $info -ForegroundColor Green
                            Add-Content -Path $logPath -Value $info

                            # Also dump file info
                            $peInfo = "$dest.info.txt"
                            @(
                                "Original Path: $path",
                                "Copy Time    : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')",
                                "Size         : $size bytes",
                                "SHA256       : $hash",
                                ""
                            ) | Set-Content $peInfo

                            # Try to get PE info
                            try {
                                $pe = [System.Reflection.Assembly]::LoadFile($dest)
                                Add-Content $peInfo "Assembly: $($pe.FullName)"
                            } catch {}

                            # Get digital signature
                            try {
                                $sig = Get-AuthenticodeSignature $dest
                                Add-Content $peInfo "Signature Status : $($sig.Status)"
                                Add-Content $peInfo "Signer           : $($sig.SignerCertificate.Subject)"
                                Add-Content $peInfo "Issuer           : $($sig.SignerCertificate.Issuer)"
                                Add-Content $peInfo "Thumbprint       : $($sig.SignerCertificate.Thumbprint)"
                                Add-Content $peInfo "Serial           : $($sig.SignerCertificate.SerialNumber)"
                            } catch {}

                        } catch {
                            $err = "$(Get-Date -Format 'HH:mm:ss.fff') [FAIL] Copy failed: $_ (file mungkin locked/deleted)"
                            Write-Host $err -ForegroundColor Red
                            Add-Content -Path $logPath -Value $err
                        }
                    } else {
                        $gone = "$(Get-Date -Format 'HH:mm:ss.fff') [GONE] File sudah dihapus sebelum bisa copy: $path"
                        Write-Host $gone -ForegroundColor Red
                        Add-Content -Path $logPath -Value $gone
                    }
                }
            }

            $msgData = @{ OutputDir = $OutputDir; LogFile = $logFile }

            Register-ObjectEvent -InputObject $watcher -EventName Created -Action $action -MessageData $msgData | Out-Null
            Register-ObjectEvent -InputObject $watcher -EventName Changed -Action $action -MessageData $msgData | Out-Null

            $watchers += $watcher
        } catch {
            Log "[WARN] Cannot watch $watchPath for $ext : $_"
        }
    }
}

Log "[OK] Watching $($watchers.Count) paths"

# ============================================================
# METHOD 2: Polling scan (backup, catches what watcher misses)
# ============================================================
Log "[*] Taking baseline snapshot of .sys files..."

$baseline = @{}
foreach ($watchPath in $WatchPaths) {
    if (-not (Test-Path $watchPath)) { continue }
    Get-ChildItem $watchPath -Recurse -Filter "*.sys" -ErrorAction SilentlyContinue |
        ForEach-Object { $baseline[$_.FullName] = $_.Length }
}
Log "[OK] Baseline: $($baseline.Count) existing .sys files"

# ============================================================
# METHOD 3: Service registry monitor
# ============================================================
Log "[*] Taking baseline of driver services..."
$svcBaseline = @{}
Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue |
    Where-Object {
        $type = (Get-ItemProperty $_.PSPath -Name Type -ErrorAction SilentlyContinue).Type
        $type -eq 1 -or $type -eq 2  # Kernel driver or File system driver
    } | ForEach-Object {
        $svcBaseline[$_.PSChildName] = $true
    }
Log "[OK] Baseline: $($svcBaseline.Count) driver services"

Write-Host ""
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host "  MONITORING AKTIF" -ForegroundColor Cyan
Write-Host "============================================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Sekarang jalankan spoofer target." -ForegroundColor Yellow
Write-Host "  Script ini akan:" -ForegroundColor Yellow
Write-Host "  - Detect file .sys/.dll/.exe baru (realtime)" -ForegroundColor Yellow
Write-Host "  - Copy sebelum dihapus" -ForegroundColor Yellow
Write-Host "  - Log signature dan hash" -ForegroundColor Yellow
Write-Host "  - Detect service/driver baru di registry" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Tekan Ctrl+C untuk stop" -ForegroundColor Gray
Write-Host ""

# ============================================================
# MAIN LOOP: Poll for new services + files every 2 seconds
# ============================================================
$pollCount = 0
try {
    while ($true) {
        Start-Sleep -Seconds 2
        $pollCount++

        # Check new driver services every 5 polls (10 sec)
        if ($pollCount % 5 -eq 0) {
            Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services" -ErrorAction SilentlyContinue |
                Where-Object {
                    $type = (Get-ItemProperty $_.PSPath -Name Type -ErrorAction SilentlyContinue).Type
                    ($type -eq 1 -or $type -eq 2) -and -not $svcBaseline.ContainsKey($_.PSChildName)
                } | ForEach-Object {
                    $svcName = $_.PSChildName
                    $svcBaseline[$svcName] = $true

                    $imagePath = (Get-ItemProperty $_.PSPath -Name ImagePath -ErrorAction SilentlyContinue).ImagePath
                    $start = (Get-ItemProperty $_.PSPath -Name Start -ErrorAction SilentlyContinue).Start

                    Log "[NEW SERVICE] $svcName"
                    Log "  ImagePath: $imagePath"
                    Log "  Start: $start (0=Boot,1=System,2=Auto,3=Manual)"

                    # Try to copy the driver binary
                    if ($imagePath) {
                        $driverPath = $imagePath -replace '\\SystemRoot\\','C:\Windows\'
                        $driverPath = $driverPath -replace '\\??\\',''
                        $driverPath = [Environment]::ExpandEnvironmentVariables($driverPath)

                        if (Test-Path $driverPath) {
                            $safeName = "${svcName}_$(Get-Date -Format 'HHmmss').sys"
                            $dest = Join-Path $OutputDir $safeName
                            try {
                                Copy-Item $driverPath $dest -Force
                                $size = (Get-Item $dest).Length
                                $hash = (Get-FileHash $dest -Algorithm SHA256).Hash
                                Log "[COPIED SERVICE DRIVER] $driverPath -> $dest ($size bytes)"
                                Log "  SHA256: $hash"

                                $sig = Get-AuthenticodeSignature $dest -ErrorAction SilentlyContinue
                                if ($sig) {
                                    Log "  Signature: $($sig.Status) - $($sig.SignerCertificate.Subject)"
                                }
                            } catch {
                                Log "[FAIL] Cannot copy service driver: $_"
                            }
                        }
                    }
                }
        }

        # Check new .sys files every 10 polls (20 sec)
        if ($pollCount % 10 -eq 0) {
            foreach ($watchPath in $WatchPaths) {
                if (-not (Test-Path $watchPath)) { continue }
                Get-ChildItem $watchPath -Recurse -Filter "*.sys" -ErrorAction SilentlyContinue |
                    Where-Object { -not $baseline.ContainsKey($_.FullName) } |
                    ForEach-Object {
                        $baseline[$_.FullName] = $_.Length
                        Log "[POLL DETECT] New .sys: $($_.FullName) ($($_.Length) bytes)"

                        $safeName = "$($_.Name)_poll_$(Get-Date -Format 'HHmmss')"
                        $dest = Join-Path $OutputDir $safeName
                        try {
                            Copy-Item $_.FullName $dest -Force
                            Log "[POLL COPIED] $($_.FullName) -> $dest"
                        } catch {
                            Log "[POLL FAIL] Cannot copy: $_"
                        }
                    }
            }
        }

        # Heartbeat every 30 polls (60 sec)
        if ($pollCount % 30 -eq 0) {
            $mins = [math]::Round($pollCount * 2 / 60, 1)
            $intercepted = (Get-ChildItem $OutputDir -File -ErrorAction SilentlyContinue).Count
            Write-Host "  [heartbeat] Running ${mins}min, intercepted $intercepted files" -ForegroundColor DarkGray
        }
    }
} finally {
    # Cleanup watchers
    Log "[*] Cleaning up watchers..."
    Get-EventSubscriber | Unregister-Event -ErrorAction SilentlyContinue
    foreach ($w in $watchers) { $w.Dispose() }
    Log "[DONE] Intercept stopped. Files saved to: $OutputDir"
}
