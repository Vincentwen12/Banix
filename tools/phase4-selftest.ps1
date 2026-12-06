#Requires -Version 5.1
<#
    Banix phase 4 acceptance driver (tools/phase4-selftest.ps1)

    Scenarios, each with its OWN cmdline and expectation set:

      1. user     banix.selftest=user     ring 3 program runs write(1,...) and exits 0
      2. uaccess  banix.selftest=uaccess  every bad user pointer -> -EFAULT, NO panic
      3. abi      banix.selftest=abi      ABI version negotiation reports 1
      4. reverse  banix.selftest=none     must print "skipped" and NEVER "ALL PASSED"

    The reverse scenario exists because "ALL PASSED appeared" is weak evidence on its
    own: a self-test that always reports success would also satisfy it. Asserting that
    NOTHING is reported when the self-test is switched off is what makes the other
    scenarios meaningful.

    Depends only on boottest.ps1's machine-readable contract:
        [boottest] RESULT: PASS / RESULT: FAIL / MISSING: <kw>

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\phase4-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\phase4-selftest.ps1 -Only uaccess

    Exit codes: 0 = all selected scenarios passed; 1 = at least one failed;
                2 = missing prerequisite / -Only matched nothing

    This file is intentionally pure ASCII with no BOM: pure ASCII parses correctly under
    any host code page, whereas non-ASCII text can be mangled or break the parser.
#>
param(
    [string]$Only = '',
    [int]$TimeoutSec = 90
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Continue'    # decisions come from exit codes, not exceptions

$Root = Split-Path -Parent $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }
$BuildScript = Join-Path $Root 'build.ps1'
$BootTest    = Join-Path $Root 'tools\boottest.ps1'

# The expected ABI version is read from the FROZEN HEADER, never hardcoded here.
# Phase 5 bumped it 1 -> 2 and phase 6 will bump it again; a hardcoded literal turns
# every legitimate bump into an apparent regression in this script.
$syscallHdr = Join-Path $Root 'include\banix\syscall.h'
$abiVersion = 1
if (Test-Path -LiteralPath $syscallHdr) {
    $m = [regex]::Match([System.IO.File]::ReadAllText($syscallHdr),
                        '#define\s+BANIX_SYSCALL_ABI_VERSION\s+(\d+)')
    if ($m.Success) { $abiVersion = [int]$m.Groups[1].Value }
}
$expectAbi = "abi_version=$abiVersion"
Write-Host "[phase4] expecting ABI version $abiVersion (from include/banix/syscall.h)"

foreach ($f in @($BuildScript, $BootTest)) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Host "[phase4] ERROR: missing required file: $f" -ForegroundColor Red
        exit 2
    }
}

$scenarios = @(
    [pscustomobject]@{
        Name   = 'user'
        Cmdline = 'banix.selftest=user'
        Expect = @(
            'selftest user: PASS',
            'hello' ,                       # the ring 3 program's write(1, ...) output
            $expectAbi,
            'init: exited with code 0'
        )
        Absent = @()
    },
    [pscustomobject]@{
        Name   = 'uaccess'
        Cmdline = 'banix.selftest=uaccess'
        Expect = @(
            'selftest uaccess: PASS',
            'uaccess: all EFAULT'
        )
        # A bad-pointer test that panics has NOT passed, even if it printed the line.
        Absent = @('panic:', 'CRASH DUMP', 'exception 0x')
    },
    [pscustomobject]@{
        Name   = 'abi'
        Cmdline = 'banix.selftest=abi'
        Expect = @(
            'selftest abi: PASS',
            $expectAbi
        )
        Absent = @()
    },
    [pscustomobject]@{
        Name   = 'reverse'
        Cmdline = 'banix.selftest=none'
        Expect = @('selftest: skipped')
        Absent = @('selftest: ALL PASSED')
    }
)

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase4] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase4] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()

foreach ($s in $selected) {
    Write-Host ''
    Write-Host "================ scenario: $($s.Name) ================" -ForegroundColor Cyan
    Write-Host "  cmdline: $($s.Cmdline)"

    $blog = Join-Path $env:TEMP ("banix-phase4-build-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $blog) { Remove-Item -LiteralPath $blog -Force }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $BuildScript -Cmdline $s.Cmdline *> $blog
    $bcode = $LASTEXITCODE
    if ($bcode -ne 0) {
        Write-Host "  BUILD FAILED (exit $bcode), tail of log:" -ForegroundColor Red
        if (Test-Path -LiteralPath $blog) {
            Get-Content -LiteralPath $blog -Tail 25 | ForEach-Object { Write-Host "    $_" }
        }
        $results += [pscustomobject]@{ Name = $s.Name; Ok = $false; Detail = 'build failed' }
        continue
    }
    Write-Host '  build OK' -ForegroundColor DarkGray

    $slog = Join-Path $Root ("build\p4-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $slog) { Remove-Item -LiteralPath $slog -Force }

    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase4-test-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $tlog) { Remove-Item -LiteralPath $tlog -Force }
    & powershell -NoProfile -ExecutionPolicy Bypass -File $BootTest `
        -Expect $expectArg -TimeoutSec $TimeoutSec -SerialLog $slog *> $tlog
    $tcode = $LASTEXITCODE

    $detail = ''
    $problems = @()
    if (Test-Path -LiteralPath $tlog) {
        $lines = Get-Content -LiteralPath $tlog
        $lines | Where-Object { $_ -match 'RESULT:|MISSING:' } | ForEach-Object { Write-Host "  $($_.Trim())" }
        $miss = ($lines | Where-Object { $_ -match 'MISSING:' } | Select-Object -Last 1)
        if ($miss) { $detail = $miss.Trim() }
        elseif ($tcode -ne 0) { $detail = "boottest exit $tcode" }
    } else {
        $detail = 'no boottest output'
    }

    # ---- independent re-check straight from the serial log ----
    $serial = ''
    if (Test-Path -LiteralPath $slog) {
        for ($try = 0; $try -lt 10; $try++) {
            try {
                $fs = [System.IO.File]::Open($slog, [System.IO.FileMode]::Open,
                        [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
                $sr = New-Object System.IO.StreamReader($fs)
                $serial = $sr.ReadToEnd()
                $sr.Close(); $fs.Close()
                break
            } catch { Start-Sleep -Milliseconds 200 }
        }
    }
    $clean = $serial -replace "\x1b\[[0-9;]*[A-Za-z]", '' -replace "\x1b\][^\x07]*\x07", ''

    foreach ($a in $s.Absent) {
        if ($clean -match [regex]::Escape($a)) {
            $problems += "must NOT contain: $a"
        }
    }

    # the reverse scenario additionally must not have run the suite
    if ($s.Name -eq 'reverse') {
        if ($clean -match 'selftest (pmm|heap|vfs|kthread): ') {
            $problems += 'self-tests ran even though selftest=none'
        }
    }

    if ($tcode -eq 0 -and $problems.Count -eq 0) {
        Write-Host "  scenario $($s.Name): PASS" -ForegroundColor Green
        $results += [pscustomobject]@{ Name = $s.Name; Ok = $true; Detail = '' }
    } else {
        if ($problems.Count -gt 0) {
            foreach ($p in $problems) { Write-Host "  PROBLEM: $p" -ForegroundColor Red }
            $detail = $problems -join '; '
        }
        Write-Host "  scenario $($s.Name): FAIL -- $detail" -ForegroundColor Red
        $results += [pscustomobject]@{ Name = $s.Name; Ok = $false; Detail = $detail }
    }
}

$failed = @($results | Where-Object { -not $_.Ok })
Write-Host ''
Write-Host '================ phase 4 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $mark = if ($r.Ok) { 'PASS' } else { 'FAIL' }
    $tail = if ($r.Ok) { '' } else { "  <- $($r.Detail)" }
    Write-Host ("  {0,-10} {1}{2}" -f $r.Name, $mark, $tail)
}
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host "phase 4 acceptance: ALL PASSED ($($results.Count)/$($results.Count))" -ForegroundColor Green
    exit 0
} else {
    Write-Host "phase 4 acceptance: $($failed.Count)/$($results.Count) scenario(s) FAILED" -ForegroundColor Red
    exit 1
}
