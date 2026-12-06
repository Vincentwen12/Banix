#Requires -Version 5.1
<#
    Banix phase 3 acceptance driver (tools/phase3-selftest.ps1)

    Scenarios, each with its OWN expectation set and its own cmdline:

      1. all          the full suite (phase 2 + phase 3), 16 sub-tests, ALL PASSED
      2. sched        only the thread-interleaving sub-test, preemption ON
      3. preempt-off  preemption OFF, threads busy-wait: NO interleaving may appear
      4. yield-on     preemption OFF but threads sched_yield: interleaving MUST appear
      5. reverse-none selftest=none must print "skipped" and NEVER "ALL PASSED"

    Scenarios 3 and 4 are the REVERSE VERIFICATION pair. "Interleaving was observed"
    on its own is weak evidence: if the three threads merely happened to run one after
    another, a naive test would still report success. Asserting that interleaving
    DISAPPEARS when preemption is switched off (and REAPPEARS when the threads yield,
    even with preemption still off) is what actually pins the behaviour on preemption.

    Two independent levels of checking, deliberately:
      - the kernel asserts internally and prints `selftest kthread: PASS/FAIL`;
      - this script ALSO parses the `sched: mode=... switches=N` line and re-checks the
        bound itself, so a kernel-side test that lies (or a threshold that drifted)
        cannot produce a green run.

    Depends only on boottest.ps1's machine-readable contract:
        [boottest] RESULT: PASS / RESULT: FAIL / MISSING: <kw>

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\phase3-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\phase3-selftest.ps1 -Only preempt-off

    Exit codes: 0 = all selected scenarios passed; 1 = at least one failed;
                2 = missing prerequisite / -Only matched nothing

    This file is intentionally pure ASCII with no BOM: pure ASCII parses correctly
    under any host code page, whereas non-ASCII text can be mangled or break the parser.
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

foreach ($f in @($BuildScript, $BootTest)) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Host "[phase3] ERROR: missing required file: $f" -ForegroundColor Red
        exit 2
    }
}

$fullSuite = @(
    'selftest pmm: PASS',
    'selftest heap: PASS',
    'selftest paging: PASS',
    'selftest sync: PASS',
    'selftest timer: PASS',
    'selftest ipc-port: PASS',
    'selftest ipc-mq: PASS',
    'selftest shm: PASS',
    'selftest kthread: PASS',
    'selftest ctx-switch: PASS',
    'selftest preempt: PASS',
    'selftest yield: PASS',
    'selftest clone: PASS',
    'selftest waitq: PASS',
    'selftest signals: PASS',
    'selftest sched-leak: PASS',
    'selftest: ALL PASSED'
)

# SwitchThreshold: the bound re-checked independently from the serial log.
#   MinSwitches = $null -> no lower bound; MaxSwitches = $null -> no upper bound
$scenarios = @(
    [pscustomobject]@{
        Name          = 'all'
        Cmdline       = 'banix.selftest=all'
        Expect        = $fullSuite
        Absent        = @()
        Mode          = 'preempt-on'
        MinSwitches   = 5
        MaxSwitches   = $null
    },
    [pscustomobject]@{
        Name          = 'sched'
        Cmdline       = 'banix.selftest=sched'
        Expect        = @('selftest kthread: PASS', 'selftest: ALL PASSED')
        Absent        = @()
        Mode          = 'sched-only'
        MinSwitches   = 5
        MaxSwitches   = $null
    },
    [pscustomobject]@{
        Name          = 'preempt-off'
        Cmdline       = 'banix.selftest=preempt-off'
        Expect        = @('selftest kthread: PASS', 'selftest: ALL PASSED')
        Absent        = @()
        Mode          = 'preempt-off'
        MinSwitches   = $null
        MaxSwitches   = 3        # deterministic expectation is exactly 3: the first
                                 # record counts as a transition (initial last=0 vs t1),
                                 # plus the two baton passes t1->t2 and t2->t3
    },
    [pscustomobject]@{
        Name          = 'yield-on'
        Cmdline       = 'banix.selftest=yield-on'
        Expect        = @('selftest kthread: PASS', 'selftest: ALL PASSED')
        Absent        = @()
        Mode          = 'yield-on'
        MinSwitches   = 5
        MaxSwitches   = $null
    },
    [pscustomobject]@{
        Name          = 'reverse-none'
        Cmdline       = 'banix.selftest=none'
        Expect        = @('selftest: skipped')
        Absent        = @('selftest: ALL PASSED')
        Mode          = $null
        MinSwitches   = $null
        MaxSwitches   = $null
    }
)

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase3] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase3] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()

foreach ($s in $selected) {
    Write-Host ''
    Write-Host "================ scenario: $($s.Name) ================" -ForegroundColor Cyan
    Write-Host "  cmdline: $($s.Cmdline)"

    $blog = Join-Path $env:TEMP ("banix-phase3-build-{0}.log" -f $s.Name)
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

    # Own the serial log path so we can re-check the switch counts ourselves.
    $slog = Join-Path $Root ("build\p3-{0}.log" -f $s.Name)
    if (Test-Path -LiteralPath $slog) { Remove-Item -LiteralPath $slog -Force }

    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase3-test-{0}.log" -f $s.Name)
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

    if ($s.Mode) {
        $m = [regex]::Match($clean, 'sched: mode=(\S+) switches=(\d+)')
        if (-not $m.Success) {
            $problems += 'serial log has no "sched: mode=... switches=..." line'
        } else {
            $gotMode = $m.Groups[1].Value
            $gotSw   = [int]$m.Groups[2].Value
            Write-Host ("  log says: mode={0} switches={1}" -f $gotMode, $gotSw) -ForegroundColor DarkGray
            if ($gotMode -ne $s.Mode) { $problems += "mode=$gotMode, expected $($s.Mode)" }
            if ($null -ne $s.MinSwitches -and $gotSw -lt $s.MinSwitches) {
                $problems += "switches=$gotSw < minimum $($s.MinSwitches) (no interleaving observed)"
            }
            if ($null -ne $s.MaxSwitches -and $gotSw -gt $s.MaxSwitches) {
                $problems += "switches=$gotSw > maximum $($s.MaxSwitches) (interleaving appeared where it must not)"
            }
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
Write-Host '================ phase 3 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $mark = if ($r.Ok) { 'PASS' } else { 'FAIL' }
    $tail = if ($r.Ok) { '' } else { "  <- $($r.Detail)" }
    Write-Host ("  {0,-14} {1}{2}" -f $r.Name, $mark, $tail)
}
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host "phase 3 acceptance: ALL PASSED ($($results.Count)/$($results.Count))" -ForegroundColor Green
    exit 0
} else {
    Write-Host "phase 3 acceptance: $($failed.Count)/$($results.Count) scenario(s) FAILED" -ForegroundColor Red
    exit 1
}
