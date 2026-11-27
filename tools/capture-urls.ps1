# capture-urls.ps1 — Capture network URLs dari carbonspoofer Loader.exe
# Jalankan sebagai Administrator di PowerShell

param(
    [string]$LoaderPath = "$env:USERPROFILE\Downloads\permkernel\Loader\Loader.exe",
    [string]$OutDir = "$env:USERPROFILE\Desktop\carbon-capture"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

Write-Host "=== Carbon Spoofer URL Capture ===" -ForegroundColor Cyan
Write-Host ""

# --- Method 1: netsh trace (built-in, no install needed) ---
Write-Host "[1/3] Starting netsh network trace..." -ForegroundColor Yellow
$etlFile = "$OutDir\capture.etl"
netsh trace start capture=yes tracefile=$etlFile maxsize=100 overwrite=yes | Out-Null
Write-Host "      Network trace active" -ForegroundColor Green

# --- Method 2: DNS cache before/after ---
Write-Host "[2/3] Saving DNS cache (before)..." -ForegroundColor Yellow
ipconfig /displaydns | Out-File "$OutDir\dns_before.txt" -Encoding UTF8

# --- Method 3: Monitor TCP connections ---
Write-Host "[3/3] Starting connection monitor..." -ForegroundColor Yellow
$connJob = Start-Job -ScriptBlock {
    param($outDir)
    $seen = @{}
    $log = "$outDir\connections.txt"
    "=== TCP Connections Log ===" | Out-File $log
    "" | Out-File $log -Append
    while ($true) {
        $conns = Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
            Where-Object { $_.RemotePort -in @(80, 443, 8080, 8443) -and $_.RemoteAddress -ne "127.0.0.1" }
        foreach ($c in $conns) {
            $key = "$($c.OwningProcess):$($c.RemoteAddress):$($c.RemotePort)"
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                $proc = Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue
                $entry = "[$(Get-Date -Format 'HH:mm:ss.fff')] PID=$($c.OwningProcess) ($($proc.ProcessName)) -> $($c.RemoteAddress):$($c.RemotePort)"
                $entry | Out-File $log -Append
                try {
                    $dns = [System.Net.Dns]::GetHostEntry($c.RemoteAddress).HostName
                    "    DNS: $dns" | Out-File $log -Append
                } catch {}
            }
        }
        Start-Sleep -Milliseconds 200
    }
} -ArgumentList $OutDir

Write-Host ""
Write-Host "=== READY ===" -ForegroundColor Green
Write-Host "Sekarang jalankan Loader.exe:" -ForegroundColor White
Write-Host "  $LoaderPath" -ForegroundColor Gray
Write-Host ""
Write-Host "Tekan ENTER setelah Loader.exe selesai (atau error)..." -ForegroundColor Yellow
Read-Host

# --- Stop everything ---
Write-Host ""
Write-Host "Stopping capture..." -ForegroundColor Yellow

Stop-Job $connJob -ErrorAction SilentlyContinue
Receive-Job $connJob -ErrorAction SilentlyContinue | Out-Null
Remove-Job $connJob -ErrorAction SilentlyContinue

# DNS after
ipconfig /displaydns | Out-File "$OutDir\dns_after.txt" -Encoding UTF8

# Stop netsh trace
netsh trace stop | Out-Null

# --- Extract new DNS entries ---
Write-Host "Analyzing DNS diff..." -ForegroundColor Yellow
$dnsBefore = (Get-Content "$OutDir\dns_before.txt" | Select-String "Record Name" | ForEach-Object { $_.Line.Split(":")[1].Trim() }) | Sort-Object -Unique
$dnsAfter = (Get-Content "$OutDir\dns_after.txt" | Select-String "Record Name" | ForEach-Object { $_.Line.Split(":")[1].Trim() }) | Sort-Object -Unique
$newDns = $dnsAfter | Where-Object { $_ -notin $dnsBefore }

$report = "$OutDir\REPORT.txt"
"=== Carbon Spoofer URL Capture Report ===" | Out-File $report
"Date: $(Get-Date)" | Out-File $report -Append
"" | Out-File $report -Append

"--- New DNS Lookups ---" | Out-File $report -Append
if ($newDns) {
    $newDns | ForEach-Object { "  $_" } | Out-File $report -Append
} else {
    "  (none detected)" | Out-File $report -Append
}
"" | Out-File $report -Append

"--- TCP Connections ---" | Out-File $report -Append
if (Test-Path "$OutDir\connections.txt") {
    Get-Content "$OutDir\connections.txt" | Out-File $report -Append
}
"" | Out-File $report -Append

"--- Files ---" | Out-File $report -Append
"  capture.etl    : Full packet capture (open with Microsoft Network Monitor or etl2pcapng)" | Out-File $report -Append
"  dns_before.txt : DNS cache before Loader.exe" | Out-File $report -Append
"  dns_after.txt  : DNS cache after Loader.exe" | Out-File $report -Append
"  connections.txt: TCP connections log" | Out-File $report -Append

# Show results
Write-Host ""
Write-Host "=== RESULTS ===" -ForegroundColor Cyan
Write-Host ""
Write-Host "New DNS lookups:" -ForegroundColor Green
if ($newDns) {
    $newDns | ForEach-Object { Write-Host "  $_" -ForegroundColor White }
} else {
    Write-Host "  (none — mungkin pakai IP langsung atau cache)" -ForegroundColor Gray
}

Write-Host ""
Write-Host "TCP Connections:" -ForegroundColor Green
if (Test-Path "$OutDir\connections.txt") {
    Get-Content "$OutDir\connections.txt" | ForEach-Object { Write-Host "  $_" -ForegroundColor White }
}

Write-Host ""
Write-Host "Output saved to: $OutDir" -ForegroundColor Cyan
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  1. Buka REPORT.txt untuk summary" -ForegroundColor White
Write-Host "  2. Convert ETL ke pcap: etl2pcapng capture.etl capture.pcap" -ForegroundColor White
Write-Host "  3. Buka capture.pcap di Wireshark untuk detail HTTP/HTTPS" -ForegroundColor White
Write-Host ""
