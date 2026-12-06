#Requires -Version 5.1
<#
    Banix phase 2 acceptance driver (tools/phase2-selftest.ps1)

    Runs three scenarios, each with its OWN expectation set (a fault scenario can
    obviously never print "ALL PASSED", so one shared keyword list would be wrong):

      1. all        every sub-test PASS + tick 100/200/300 + paging switched CR3
      2. fault-div0 #DE caught + full crash dump
      3. fault-pf   #PF caught + cr2 printed + full crash dump

    Per scenario:  build.ps1 -Cmdline <value>   then   boottest.ps1 -Expect <keywords>

    "cmdline" is a per-entry Limine option. build.ps1 only rewrites the two copies
    inside build\esp, so the repository limine.conf is never modified.

    This script deliberately depends only on boottest.ps1's machine-readable result
    lines, not on its human-readable wording:
        [boottest] RESULT: PASS
        [boottest] RESULT: FAIL
        [boottest] MISSING: <kw1>, <kw2>

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\phase2-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\phase2-selftest.ps1 -Only all
        powershell -ExecutionPolicy Bypass -File tools\phase2-selftest.ps1 -TimeoutSec 90

    Exit codes: 0 = all selected scenarios passed; 1 = at least one failed;
                2 = missing prerequisite / -Only matched nothing

    This file is intentionally pure ASCII, and deliberately has no BOM: pure ASCII
    parses correctly under any host code page, whereas non-ASCII text can be mangled
    or break the parser.
#>
param(
    [string]$Only = '',
    [int]$TimeoutSec = 60
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'    # decisions are made from exit codes, not exceptions

$Root = Split-Path -Parent $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }
$BuildScript = Join-Path $Root 'build.ps1'
$BootTest    = Join-Path $Root 'tools\boottest.ps1'

foreach ($f in @($BuildScript, $BootTest)) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Host "[phase2] ERROR: missing required file: $f" -ForegroundColor Red
        exit 2
    }
}

# Keywords are single words or contiguous fragments, so neither ANSI stripping nor
# whitespace folding in boottest.ps1 can affect them.
$scenarios = @(
    [pscustomobject]@{
        Name    = 'all'
        Cmdline = 'banix.selftest=all'
        Expect  = @(
            'paging: switched',
            'selftest pmm: PASS',
            'selftest heap: PASS',
            'selftest paging: PASS',
            'selftest sync: PASS',
            'selftest timer: PASS',
            'selftest ipc-port: PASS',
            'selftest ipc-mq: PASS',
            'selftest shm: PASS',
            'tick: 100',
            'tick: 200',
            'tick: 300',
            'selftest: ALL PASSED'
        )
    },
    [pscustomobject]@{
        Name    = 'fault-div0'
        Cmdline = 'banix.selftest=fault-div0'
        Expect  = @(
            'selftest: triggering #DE',
            'exception 0x00 (#DE)',
            'cr2=',
            'END CRASH DUMP'
        )
    },
    [pscustomobject]@{
        Name    = 'fault-pf'
        Cmdline = 'banix.selftest=fault-pf'
        Expect  = @(
            'selftest: triggering #PF',
            'exception 0x0e (#PF)',
            'cr2=0x',
            'END CRASH DUMP'
        )
    }
)

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase2] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase2] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()

foreach ($s in $selected) {
    Write-Host ''
    Write-Host "================ scenario: $($s.Name) ================" -ForegroundColor Cyan
    Write-Host "  cmdline: $($s.Cmdline)"

    # ---- 1) rebuild the image with this scenario's cmdline ----
    $blog = Join-Path $env:TEMP ("banix-phase2-build-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $blog) { Remove-Item -LiteralPath $blog -Force }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $BuildScript -Cmdline $s.Cmdline *> $blog
    $bcode = $LASTEXITCODE

    if ($bcode -ne 0) {
        Write-Host "  BUILD FAILED (exit $bcode), tail of log:" -ForegroundColor Red
        if (Test-Path -LiteralPath $blog) {
            Get-Content -LiteralPath $blog -Tail 25 | ForEach-Object { Write-Host "    $_" }
        }
        $results += [pscustomobject]@{ Name = $s.Name; Ok = $false; Build = $bcode; Test = 'n/a'; Detail = 'build failed' }
        continue
    }
    Write-Host '  build OK' -ForegroundColor DarkGray

    # ---- 2) headless boot, assert this scenario's keywords ----
    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase2-test-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $tlog) { Remove-Item -LiteralPath $tlog -Force }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $BootTest -Expect $expectArg -TimeoutSec $TimeoutSec *> $tlog
    $tcode = $LASTEXITCODE

    # Echo only the machine-readable result lines, so the full serial log does not
    # flood the console.
    $detail = ''
    if (Test-Path -LiteralPath $tlog) {
        $lines = Get-Content -LiteralPath $tlog
        $lines | Where-Object { $_ -match 'RESULT:|MISSING:' } | ForEach-Object { Write-Host "  $($_.Trim())" }
        $missLine = ($lines | Where-Object { $_ -match 'MISSING:' } | Select-Object -Last 1)
        if ($missLine) { $detail = $missLine.Trim() }
        elseif ($tcode -ne 0) { $detail = "boottest exit $tcode" }
    } else {
        $detail = 'no boottest output'
    }

    if ($tcode -eq 0) {
        Write-Host "  scenario $($s.Name): PASS" -ForegroundColor Green
    } else {
        Write-Host "  scenario $($s.Name): FAIL -- $detail" -ForegroundColor Red
    }

    $results += [pscustomobject]@{ Name = $s.Name; Ok = ($tcode -eq 0); Build = $bcode; Test = $tcode; Detail = $detail }
}

# ---- summary ----
$failed = @($results | Where-Object { -not $_.Ok })
Write-Host ''
Write-Host '================ phase 2 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $mark = if ($r.Ok) { 'PASS' } else { 'FAIL' }
    $tail = if ($r.Ok) { '' } else { "  <- $($r.Detail)" }
    Write-Host ("  {0,-12} {1}{2}" -f $r.Name, $mark, $tail)
}
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host "phase 2 acceptance: ALL PASSED ($($results.Count)/$($results.Count))" -ForegroundColor Green
    exit 0
} else {
    Write-Host "phase 2 acceptance: $($failed.Count)/$($results.Count) scenario(s) FAILED" -ForegroundColor Red
    exit 1
}
