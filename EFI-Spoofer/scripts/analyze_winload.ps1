<#
  analyze_winload.ps1 — Analyze winload.efi and ntoskrnl.exe for hook targets
  Usage:
    .\analyze_winload.ps1 -Path "C:\Windows\System32\winload.efi"
    .\analyze_winload.ps1 -Path "C:\Windows\System32\ntoskrnl.exe"
    .\analyze_winload.ps1 -Path "C:\Windows\System32\ntoskrnl.exe" -Winload "C:\Windows\System32\winload.efi"
#>
param(
    [Parameter(Mandatory=$true)]
    [string]$Path,
    [string]$Winload
)

Remove-Item alias:r -Force -ErrorAction SilentlyContinue

# --- Helpers ---
function RU16([byte[]]$buf, [int]$off) { [BitConverter]::ToUInt16($buf, $off) }
function RU32([byte[]]$buf, [int]$off) { [BitConverter]::ToUInt32($buf, $off) }
function RI32([byte[]]$buf, [int]$off) { [BitConverter]::ToInt32($buf, $off) }

function ParsePE([byte[]]$pe, [string]$label) {
    if ($pe[0] -ne 0x4D -or $pe[1] -ne 0x5A) {
        Write-Host "[$label] Not a valid PE (bad MZ)" -ForegroundColor Red; return $null
    }
    $elf = RU32 $pe 0x3C
    if ((RU32 $pe $elf) -ne 0x00004550) {
        Write-Host "[$label] Bad NT signature" -ForegroundColor Red; return $null
    }
    $coffOff = $elf + 4
    $numSec = RU16 $pe ($coffOff + 2)
    $optHdrSize = RU16 $pe ($coffOff + 16)
    $optOff = $coffOff + 20
    $magic = RU16 $pe $optOff
    if ($magic -ne 0x020B) {
        Write-Host "[$label] Not PE32+ (magic=0x$("{0:X4}" -f $magic))" -ForegroundColor Red; return $null
    }
    $sizeOfImage = RU32 $pe ($optOff + 56)

    $secStart = $optOff + $optHdrSize
    $secs = @()
    for ($i = 0; $i -lt $numSec; $i++) {
        $so = $secStart + $i * 40
        $sn = [System.Text.Encoding]::ASCII.GetString($pe, $so, 8).TrimEnd("`0")
        $secs += [PSCustomObject]@{
            Name=$sn
            VA=(RU32 $pe ($so+12))
            VSize=(RU32 $pe ($so+8))
            RawPtr=(RU32 $pe ($so+20))
            RawSize=(RU32 $pe ($so+16))
        }
    }

    Write-Host "[$label] PE32+: $numSec sections, SizeOfImage=0x$("{0:X}" -f $sizeOfImage)" -ForegroundColor Cyan
    return @{Bytes=$pe; OptOff=$optOff; Sections=$secs; NumSections=$numSec; SizeOfImage=$sizeOfImage; Label=$label}
}

function Rva2Off($info, [uint32]$rva) {
    foreach ($s in $info.Sections) {
        if ($rva -ge $s.VA -and $rva -lt ($s.VA + [Math]::Max($s.VSize, $s.RawSize))) {
            return $rva - $s.VA + $s.RawPtr
        }
    }
    return $rva
}

function DumpBytes([byte[]]$pe, [int]$off, [int]$count=64) {
    $end = [Math]::Min($pe.Length, $off + $count)
    ($pe[$off..($end-1)] | ForEach-Object { "{0:X2}" -f $_ }) -join " "
}

function FindAllExports($info) {
    $pe = $info.Bytes
    $optOff = $info.OptOff
    $expRva  = RU32 $pe ($optOff + 112)
    $expSize = RU32 $pe ($optOff + 116)
    if ($expRva -eq 0) { return @() }

    $eo = Rva2Off $info $expRva
    $numNames = RU32 $pe ($eo + 24)
    $funcRva  = RU32 $pe ($eo + 28)
    $nameRva  = RU32 $pe ($eo + 32)
    $ordRva   = RU32 $pe ($eo + 36)
    $funcOff  = Rva2Off $info $funcRva
    $nameOff  = Rva2Off $info $nameRva
    $ordOff   = Rva2Off $info $ordRva

    $exports = @()
    for ($i = 0; $i -lt $numNames; $i++) {
        $nrva = RU32 $pe ($nameOff + $i * 4)
        $nfo  = Rva2Off $info $nrva
        $nm = ""; $j = $nfo
        while ($j -lt $pe.Length -and $pe[$j] -ne 0) { $nm += [char]$pe[$j]; $j++ }
        $ord = RU16 $pe ($ordOff + $i * 2)
        $fRva = RU32 $pe ($funcOff + $ord * 4)
        $exports += [PSCustomObject]@{Name=$nm; Ordinal=$ord; RVA=$fRva; FileOff=(Rva2Off $info $fRva)}
    }
    return $exports
}

function FindPatternInFile([byte[]]$pe, [byte[]]$pattern, [byte[]]$mask, [int]$startOff=0) {
    $pLen = $pattern.Length
    $results = @()
    for ($i = $startOff; $i -le ($pe.Length - $pLen); $i++) {
        $match = $true
        for ($j = 0; $j -lt $pLen; $j++) {
            if ($mask[$j] -eq [byte][char]'x' -and $pe[$i+$j] -ne $pattern[$j]) {
                $match = $false; break
            }
        }
        if ($match) { $results += $i }
    }
    return $results
}

# ============================
# Main analysis
# ============================

$info = ParsePE ([System.IO.File]::ReadAllBytes($Path)) (Split-Path $Path -Leaf)
if (-not $info) { exit 1 }

$pe = $info.Bytes
$label = $info.Label
$isNtoskrnl = $label -match "ntoskrnl"
$isWinload  = $label -match "winload"

# === Section map ===
Write-Host "`n=== Section Map ===" -ForegroundColor Yellow
foreach ($s in $info.Sections) {
    Write-Host ("  {0,-8} VA=0x{1:X8} VSize=0x{2:X8} Raw=0x{3:X8} RawSz=0x{4:X8}" -f $s.Name, $s.VA, $s.VSize, $s.RawPtr, $s.RawSize)
}

# === Exports ===
Write-Host "`n=== PE Exports ===" -ForegroundColor Yellow
$allExports = FindAllExports $info
Write-Host "  Total named exports: $($allExports.Count)"

# Targets hooks.c needs from ntoskrnl at runtime
$hookTargets = @(
    "ObReferenceObjectByName",
    "IoDriverObjectType",
    "PsLoadedModuleList",
    "WmipSMBiosTablePhysicalAddress",
    "NtLoadDriver",
    "ZwLoadDriver",
    "ZwUnloadDriver",
    "IopLoadDriver"
)

$foundExports = @()
foreach ($exp in $allExports) {
    foreach ($t in $hookTargets) {
        if ($exp.Name -eq $t) {
            $foundExports += $exp
            $bytes = DumpBytes $pe $exp.FileOff 32
            Write-Host ("  [FOUND] {0}: ord={1}, RVA=0x{2:X}, off=0x{3:X}" -f $exp.Name, $exp.Ordinal, $exp.RVA, $exp.FileOff) -ForegroundColor Green
            Write-Host "          $bytes"
        }
    }
    # Also catch any *LoadDriver* wildcard matches
    if ($exp.Name -like "*LoadDriver*" -and $exp.Name -notin $hookTargets) {
        Write-Host ("  [MATCH] {0}: ord={1}, RVA=0x{2:X}" -f $exp.Name, $exp.Ordinal, $exp.RVA) -ForegroundColor DarkGreen
    }
}

if ($foundExports.Count -eq 0) {
    Write-Host "  No hook-target exports found. First 10:" -ForegroundColor DarkYellow
    $allExports | Select-Object -First 10 | ForEach-Object {
        Write-Host ("    [{0}] {1} (RVA=0x{2:X})" -f $_.Ordinal, $_.Name, $_.RVA)
    }
}

# === IopLoadDriver pattern scan (hooks.c:334-337) ===
Write-Host "`n=== IopLoadDriver pattern scan ===" -ForegroundColor Yellow
# Pattern from hooks.c: 48 89 44 24 ?? 48 8B 45 C0 48 89 44 24 ?? 4C 8B 4D ?? 4C 8B 45 B0 49 8B D6
$iopPat  = [byte[]]@(0x48,0x89,0x44,0x24,0x00,0x48,0x8B,0x45,0xC0,0x48,0x89,0x44,0x24,0x00,0x4C,0x8B,0x4D,0x00,0x4C,0x8B,0x45,0xB0,0x49,0x8B,0xD6)
$iopMask = [byte[]]([char[]]"xxxx?xxxxx xxx?xxx?xxxxxxx" | ForEach-Object { [byte]$_ })
$iopHits = FindPatternInFile $pe $iopPat $iopMask
if ($iopHits.Count -gt 0) {
    foreach ($hit in $iopHits) {
        Write-Host ("  [HIT] Pattern at file offset 0x{0:X}" -f $hit) -ForegroundColor Green
        Write-Host "        $(DumpBytes $pe $hit 32)"
        # Walk backwards for function prologue
        for ($back = 0; $back -lt 512; $back++) {
            $p = $hit - $back
            if ($p -lt 0) { break }
            if (($pe[$p] -eq 0x48 -and $pe[$p+1] -eq 0x81 -and $pe[$p+2] -eq 0xEC) -or
                ($pe[$p] -eq 0x48 -and $pe[$p+1] -eq 0x83 -and $pe[$p+2] -eq 0xEC) -or
                ($pe[$p] -eq 0x40 -and $pe[$p+1] -eq 0x55)) {
                Write-Host ("  -> Function start at 0x{0:X} (prologue: {1})" -f $p, (DumpBytes $pe $p 8)) -ForegroundColor Cyan
                break
            }
        }
    }
} else {
    Write-Host "  Not found (pattern may differ on this ntoskrnl version)" -ForegroundColor DarkYellow
    # Try alternate: search for the characteristic sequence around IopLoadDriver
    # 48 89 44 24 with nearby 4C 8B 45 and 49 8B D6
    Write-Host "  Trying relaxed scan for 49 8B D6 (mov rdx,r14) near 4C 8B 45 B0..." -ForegroundColor DarkYellow
    $altPat  = [byte[]]@(0x4C,0x8B,0x45,0xB0,0x49,0x8B,0xD6)
    $altMask = [byte[]]([char[]]"xxxxxxx" | ForEach-Object { [byte]$_ })
    $altHits = FindPatternInFile $pe $altPat $altMask
    Write-Host "  Relaxed matches: $($altHits.Count)"
    foreach ($hit in ($altHits | Select-Object -First 5)) {
        Write-Host ("    0x{0:X}: {1}" -f $hit, (DumpBytes $pe ([Math]::Max(0,$hit-16)) 48))
    }
}

# === SMBIOS pattern scan (hooks.c:226-228) ===
Write-Host "`n=== WmipSMBiosTablePhysicalAddress pattern scan ===" -ForegroundColor Yellow
$smbPat  = [byte[]]@(0x48,0x8B,0x0D,0x00,0x00,0x00,0x00,0x48,0x85,0xC9,0x74,0x00,0x8B,0x15)
$smbMask = [byte[]]([char[]]"xxx????xxxx?xx" | ForEach-Object { [byte]$_ })
$smbHits = FindPatternInFile $pe $smbPat $smbMask
Write-Host "  Matches: $($smbHits.Count)"
foreach ($hit in ($smbHits | Select-Object -First 5)) {
    $disp = RI32 $pe ($hit + 3)
    $targetFileOff = $hit + 7 + $disp
    Write-Host ("  0x{0:X}: {1}" -f $hit, (DumpBytes $pe $hit 20)) -ForegroundColor Green
    Write-Host ("    -> RIP-relative target: file offset 0x{0:X}" -f $targetFileOff) -ForegroundColor Cyan
}

# === UD2 scan ===
Write-Host "`n=== UD2 (0F 0B) scan ===" -ForegroundColor Yellow
$ud2Hits = @()
for ($i = 0; $i -lt ($pe.Length - 1); $i++) {
    if ($pe[$i] -eq 0x0F -and $pe[$i+1] -eq 0x0B) { $ud2Hits += $i }
}
Write-Host "  Total: $($ud2Hits.Count) UD2 instructions"
if ($ud2Hits.Count -le 20) {
    foreach ($h in $ud2Hits) {
        $ctx = DumpBytes $pe ([Math]::Max(0,$h-5)) 16
        Write-Host ("  0x{0:X}: {1}" -f $h, $ctx)
    }
} else {
    Write-Host "  (showing first 10)"
    foreach ($h in ($ud2Hits | Select-Object -First 10)) {
        $ctx = DumpBytes $pe ([Math]::Max(0,$h-5)) 16
        Write-Host ("  0x{0:X}: {1}" -f $h, $ctx)
    }
}

# === OslExecuteTransition pattern (winload only: jz +7; ud2 = 74 07 0F 0B) ===
if ($isWinload) {
    Write-Host "`n=== OslExecuteTransition pattern (74 07 0F 0B) ===" -ForegroundColor Yellow
    $oetPat  = [byte[]]@(0x74,0x07,0x0F,0x0B)
    $oetMask = [byte[]]([char[]]"xxxx" | ForEach-Object { [byte]$_ })
    $oetHits = FindPatternInFile $pe $oetPat $oetMask
    Write-Host "  Matches: $($oetHits.Count)"
    foreach ($hit in $oetHits) {
        Write-Host ("  0x{0:X}: {1}" -f $hit, (DumpBytes $pe ([Math]::Max(0,$hit-16)) 32))
        # Backscan for mov rcx/rax/rdx,[rip+disp32]
        $leaFound = $false
        for ($back = 4; $back -lt 256; $back++) {
            $p = $hit - $back
            if ($p -lt 0) { break }
            if ($pe[$p] -eq 0x48 -and $pe[$p+1] -eq 0x8B -and ($pe[$p+2] -in @(0x0D,0x05,0x15))) {
                $disp = RI32 $pe ($p + 3)
                $target = $p + 7 + $disp
                Write-Host ("    -> LoaderBlock ref at 0x{0:X}: disp=0x{1:X}, target=0x{2:X}" -f $p, $disp, $target) -ForegroundColor Cyan
                $leaFound = $true
                break
            }
        }
        if (-not $leaFound) {
            Write-Host "    -> No loader block ref found within 256 bytes" -ForegroundColor DarkYellow
        }
    }
}

# === If both ntoskrnl and winload provided, analyze both ===
if ($Winload -and $isNtoskrnl) {
    Write-Host "`n=== Also analyzing winload ===" -ForegroundColor Magenta
    $wlBytes = [System.IO.File]::ReadAllBytes($Winload)
    $wlInfo = ParsePE $wlBytes "winload.efi"
    if ($wlInfo) {
        $wlpe = $wlInfo.Bytes
        Write-Host "`n--- Winload OslExecuteTransition ---" -ForegroundColor Yellow
        $oetPat  = [byte[]]@(0x74,0x07,0x0F,0x0B)
        $oetMask = [byte[]]([char[]]"xxxx" | ForEach-Object { [byte]$_ })
        $oetHits = FindPatternInFile $wlpe $oetPat $oetMask
        Write-Host "  Matches: $($oetHits.Count)"
        foreach ($hit in $oetHits) {
            Write-Host ("  0x{0:X}: {1}" -f $hit, (DumpBytes $wlpe ([Math]::Max(0,$hit-16)) 32))
            for ($back = 4; $back -lt 256; $back++) {
                $p = $hit - $back
                if ($p -lt 0) { break }
                if ($wlpe[$p] -eq 0x48 -and $wlpe[$p+1] -eq 0x8B -and ($wlpe[$p+2] -in @(0x0D,0x05,0x15))) {
                    $disp = RI32 $wlpe ($p + 3)
                    $target = $p + 7 + $disp
                    Write-Host ("    -> LoaderBlock ref at 0x{0:X}: target=0x{2:X}" -f $p, $disp, $target) -ForegroundColor Cyan
                    break
                }
            }
        }
    }
}

# === Summary ===
Write-Host "`n=== Summary ===" -ForegroundColor Yellow
$expNames = $foundExports | ForEach-Object { $_.Name }
foreach ($t in $hookTargets) {
    $status = if ($t -in $expNames) { "[EXPORTED]" } else { "[INTERNAL]" }
    $color = if ($t -in $expNames) { "Green" } else { "DarkYellow" }
    Write-Host ("  {0,-10} {1}" -f $status, $t) -ForegroundColor $color
}
if ($iopHits.Count -gt 0) {
    Write-Host "  [PATTERN]  IopLoadDriver found via signature scan" -ForegroundColor Green
} else {
    Write-Host "  [MISSING]  IopLoadDriver pattern NOT found — may need updated signature" -ForegroundColor Red
}

Write-Host "`nDone." -ForegroundColor Green
