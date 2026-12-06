#requires -Version 5.1
<#
    Banix phase 5 acceptance: VFS core, tmpfs/initramfs, read-only ext2, pipes.

    Each scenario rebuilds the image with a different cmdline, boots it under QEMU
    and checks the serial log. Keyword expectations alone are not enough, so every
    scenario also re-reads the serial log directly and asserts that no panic /
    crash dump / CPU exception appeared -- a suite that prints PASS and then dies
    has not passed.

    Scenarios:
      vfs      banix.selftest=vfs   the filesystem suite alone, plus the [vfs]
                                    bring-up evidence lines (rootfs mounted,
                                    initramfs unpacked, /mnt mounted read-only)
      modules  banix.selftest=none  the Limine module list must contain the three
                                    modules the kernel consumes (init.elf,
                                    initramfs.img, ext2.img) -- this catches a
                                    limine.conf / ESP mismatch that would otherwise
                                    show up as a puzzling "no module found"
      all      banix.selftest=all   the full regression (phases 2..5) in one boot
      reverse  banix.selftest=none  the quiet boot must NOT run the suite

    Pure ASCII, no BOM (the repository convention for scripts).
#>
[CmdletBinding()]
param(
    [int]$TimeoutSec = 90,
    [string]$Only = '',
    [switch]$KeepLogs
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root = Split-Path -Parent $PSScriptRoot
$BuildScript = Join-Path $Root 'build.ps1'
$BootTest    = Join-Path $Root 'tools\boottest.ps1'

foreach ($f in @($BuildScript, $BootTest)) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Host "[phase5] ERROR: missing required file: $f" -ForegroundColor Red
        exit 2
    }
}

# The ABI version lives in the frozen header; never hardcode it in a test.
$syscallHdr = Join-Path $Root 'include\banix\syscall.h'
$abiVersion = 1
if (Test-Path -LiteralPath $syscallHdr) {
    $m = [regex]::Match([System.IO.File]::ReadAllText($syscallHdr),
                        '#define\s+BANIX_SYSCALL_ABI_VERSION\s+(\d+)')
    if ($m.Success) { $abiVersion = [int]$m.Groups[1].Value }
}
$expectAbi = "abi_version=$abiVersion"
Write-Host "[phase5] expecting ABI version $abiVersion (from include/banix/syscall.h)"

# Strings every phase 5 boot must produce once the filesystems are up.
$vfsEvidence = @(
    '[vfs] / mounted as tmpfs',
    '[vfs] initramfs: unpacked',
    '[vfs] /mnt mounted as ext2 (read-only)',
    '[fs] syscalls registered='
)

# The kernel's OWN module list (bootinfo_dump). These are checked instead of
# looking for "initramfs.img" anywhere in the log: LIMINE prints its module paths
# too, with a cursor-position escape between every character, so a loose substring
# search matches the bootloader's text and would pass even if the kernel never saw
# the modules -- a false positive.
$moduleEvidence = @(
    '[module] 0: /boot/init.elf',
    '[module] 1: /boot/initramfs.img',
    '[module] 2: /boot/ext2.img'
)

$scenarios = @(
    [pscustomobject]@{
        Name    = 'vfs'
        Cmdline = 'banix.selftest=vfs'
        Expect  = @('selftest vfs: PASS') + $vfsEvidence + $moduleEvidence
        Absent  = @('panic:', 'CRASH DUMP', 'exception 0x')
    },
    [pscustomobject]@{
        Name    = 'all'
        Cmdline = 'banix.selftest=all'
        Expect  = @('selftest: ALL PASSED', 'selftest vfs: PASS', $expectAbi) + $vfsEvidence + $moduleEvidence
        Absent  = @('panic:', 'CRASH DUMP', 'exception 0x')
    },
    [pscustomobject]@{
        Name    = 'reverse'
        Cmdline = 'banix.selftest=none'
        Expect  = @('selftest: skipped')
        Absent  = @('selftest: ALL PASSED', 'selftest vfs: PASS',
                    'panic:', 'CRASH DUMP', 'exception 0x')
    }
)

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase5] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase5] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()

foreach ($s in $selected) {
    Write-Host ''
    Write-Host "================ scenario: $($s.Name) ================" -ForegroundColor Cyan
    Write-Host "  cmdline: $($s.Cmdline)"

    $blog = Join-Path $env:TEMP ("banix-phase5-build-{0}-{1}.log" -f $s.Name, $PID)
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

    $slog = Join-Path $Root ("build\p5-{0}-{1}.log" -f $s.Name, $PID)
    if (Test-Path -LiteralPath $slog) { Remove-Item -LiteralPath $slog -Force }

    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase5-test-{0}-{1}.log" -f $s.Name, $PID)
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

    # Every scenario except 'reverse' must show the VFS bring-up evidence; a
    # keyword PASS with a silently unmounted /mnt would be a false pass.
    if ($s.Name -ne 'reverse') {
        foreach ($e in $vfsEvidence) {
            if ($clean -notmatch [regex]::Escape($e)) {
                $problems += "missing bring-up evidence: $e"
            }
        }
    }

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
Write-Host '================ phase 5 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $mark = if ($r.Ok) { 'PASS' } else { 'FAIL' }
    $tail = if ($r.Ok) { '' } else { "  <- $($r.Detail)" }
    Write-Host ("  {0,-10} {1}{2}" -f $r.Name, $mark, $tail)
}
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host "phase 5 acceptance: ALL PASSED ($($results.Count)/$($results.Count))" -ForegroundColor Green
    exit 0
} else {
    Write-Host "phase 5 acceptance: $($failed.Count)/$($results.Count) scenario(s) FAILED" -ForegroundColor Red
    exit 1
}
