#requires -Version 5.1
<#
    Banix phase 6 acceptance: ABI v4 syscalls (drv/exec/spawn/waitpid + dup),
    PCI enumeration, RTC + virtio-net probes, bex/exec and the shell.

    Structure follows phase5-selftest.ps1: each scenario rebuilds the image with a
    different Limine cmdline, boots it under QEMU via boottest.ps1 (which only reports
    whether the keywords appeared) and THEN re-reads the raw serial log independently
    and decides pass/fail from that. A keyword hit alone is never enough.

    ------------------------------------------------------------------ false passes
    The most dangerous failure mode for a serial-log test is matching text that the
    BOOTLOADER printed, not the kernel. Limine mirrors its own framebuffer text to the
    serial port with a cursor escape between every character, so after stripping ANSI a
    loose substring like "initramfs.img" or "echo" matches Limine's module list even when
    the kernel never saw a single module. phase5 hit exactly this.

    Three rules keep that from happening here:
      1. every positive expectation is a line the KERNEL prints, and almost all of them
         carry a kernel-only [tag] prefix ([pci], [rtc], [net], [module], [limine],
         selftest); the bare filenames that Limine echoes are never used as evidence;
      2. every scenario requires the kernel-alive line "[limine] base revision : " first
         (that is bootinfo_dump, i.e. the kernel really reached its own boot path). Miss
         it and the scenario fails immediately with "the log looks like Limine-only
         output", because then no other keyword can be trusted;
      3. every scenario also carries a REVERSE assertion (panic: / CRASH DUMP /
         exception 0x, plus scenario-specific "must NOT" patterns). A run that prints the
         expected line and then dies has not passed.

    ------------------------------------------------------------------ SKIP semantics
    Some phase 6 features are not in the tree yet. They must make the gate report SKIP
    with a reason (never FAIL, never a silent pass) so this script stays usable:
      exec   SKIP unless src/kernel/selftest.c has a banix.selftest=exec mode
      shell  SKIP unless user/shell.c exists AND selftest.c has a shell mode
      drivers SKIP if the boot shows no RTC / virtio probe line at all (compiled but
             not called from kmain)
    A SKIP relaxes only the POSITIVE expectations; the reverse assertions always apply.

    Pure ASCII, no BOM (repository convention for scripts).
#>
[CmdletBinding()]
param(
    [int]$TimeoutSec = 90,
    [string]$Only = '',
    # Opt-in: reap stale QEMU processes (default OFF). An unconditional system-wide kill
    # would destroy a concurrent run's VM, and the failure looks like a kernel bug.
    [switch]$ReapStaleQemu,
    # Only a QEMU started more than this many seconds ago counts as stale.
    [int]$StaleAgeSec = 60,
    # Shard tag for the SHARED $env:TEMP log names below (they are NOT inside a private tree).
    # Default = this process's PID, unique per shard run; pass -Tag for stable, greppable names.
    [string]$Tag = ''
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root       = Split-Path -Parent $PSScriptRoot
# ---- QEMU reaper (inlined on purpose: a dot-sourced helper would need an execution-policy
# grant and a resolvable path, and it would have to be copied into every shard tree. The
# policy is boottest.ps1's: kill NOTHING by default; with -ReapStaleQemu kill only processes
# older than -StaleAgeSec; a process whose start time cannot be read is left alone; always
# print pid + age so the log shows exactly what was (not) killed.
function Invoke-StaleQemuReap {
    param([bool]$Enabled = $false, [int]$StaleAgeSec = 60, [string]$Label = 'gate')
    $procs = @(Get-Process -Name 'qemu-system-x86_64' -ErrorAction SilentlyContinue)
    if ($procs.Count -eq 0) {
        if ($Enabled) { Write-Host ("  [{0}] -ReapStaleQemu: no QEMU process to consider" -f $Label) -ForegroundColor DarkGray }
        return
    }
    if (-not $Enabled) {
        Write-Host ("  [{0}] {1} QEMU process(es) present; NOT killing any (default: another run may own them; use -ReapStaleQemu to reap only stale ones)" -f $Label, $procs.Count) -ForegroundColor DarkGray
        foreach ($p in $procs) { $p.Dispose() }
        return
    }
    $killed = 0
    foreach ($p in $procs) {
        $ageSec = -1
        try { $ageSec = [int]((Get-Date) - $p.StartTime).TotalSeconds } catch { $ageSec = -1 }
        if ($ageSec -lt 0) {
            Write-Host ("  [{0}] skipping QEMU pid={1}: start time unreadable (left alone on purpose)" -f $Label, $p.Id) -ForegroundColor Yellow
        } elseif ($ageSec -lt $StaleAgeSec) {
            Write-Host ("  [{0}] skipping QEMU pid={1} (only {2}s old, below {3}s -- may be a concurrent run)" -f $Label, $p.Id, $ageSec, $StaleAgeSec) -ForegroundColor Yellow
        } else {
            try {
                $p.Kill(); $killed++
                Write-Host ("  [{0}] reaped stale QEMU pid={1} (age {2}s > {3}s)" -f $Label, $p.Id, $ageSec, $StaleAgeSec) -ForegroundColor Yellow
            } catch {
                Write-Host ("  [{0}] FAILED to kill QEMU pid={1}: {2}" -f $Label, $p.Id, $_.Exception.Message) -ForegroundColor Red
            }
        }
        $p.Dispose()
    }
    if ($killed -eq 0) {
        Write-Host ("  [{0}] -ReapStaleQemu: nothing reaped ({1} process(es) seen, all younger than {2}s or unreadable)" -f $Label, $procs.Count, $StaleAgeSec) -ForegroundColor DarkGray
    }
}
$BuildScript = Join-Path $Root 'build.ps1'
$BootTest    = Join-Path $Root 'tools\boottest.ps1'
$GateDir     = Join-Path $Root 'build\gate'
# Tag for the shared $env:TEMP logs: two shards running the SAME scenario would otherwise
# pre-delete and overwrite each other's file (the "Remove-Item before use" below).
$LogTag      = if ($Tag) { $Tag } else { "$PID" }
$SelftestSrc = Join-Path $Root 'src\kernel\selftest.c'
$SyscallHdr  = Join-Path $Root 'include\banix\syscall.h'
$ShellSrc    = Join-Path $Root 'user\shell.c'

foreach ($f in @($BuildScript, $BootTest)) {
    if (-not (Test-Path -LiteralPath $f)) {
        Write-Host "[phase6] ERROR: missing required file: $f" -ForegroundColor Red
        exit 2
    }
}
if (-not (Test-Path -LiteralPath $GateDir)) { New-Item -ItemType Directory -Force -Path $GateDir | Out-Null }

# ---- ABI version: parsed from the frozen header, never hardcoded -------------------
$abiVersion = 0
if (Test-Path -LiteralPath $SyscallHdr) {
    $m = [regex]::Match([System.IO.File]::ReadAllText($SyscallHdr),
                        '#define\s+BANIX_SYSCALL_ABI_VERSION\s+(\d+)')
    if ($m.Success) { $abiVersion = [int]$m.Groups[1].Value }
}
if ($abiVersion -eq 0) {
    Write-Host "[phase6] ERROR: cannot parse BANIX_SYSCALL_ABI_VERSION from $SyscallHdr" -ForegroundColor Red
    exit 2
}
$expectAbi = "abi_version=$abiVersion"
Write-Host "[phase6] expecting ABI version $abiVersion (parsed from include/banix/syscall.h)"

# Kernel-alive guard: printed by the kernel's bootinfo_dump, never by Limine.
$kernelAlive = '[limine] base revision : '

# Reverse assertions shared by every scenario.
$panicMarkers = @('panic:', 'CRASH DUMP', 'exception 0x')

# Which selftest modes exist today? Parsed from the kernel source so the SKIP logic
# keeps working as modes land (no hardcoded list to go stale).
$selftestText = ''
if (Test-Path -LiteralPath $SelftestSrc) { $selftestText = [System.IO.File]::ReadAllText($SelftestSrc) }
function Test-SelftestMode {
    param([string]$Mode)
    return ($selftestText -match ('str_eq\(\s*val\s*,\s*"' + [regex]::Escape($Mode) + '"\s*\)'))
}

# ---- SKIP decisions that can be made before booting -------------------------------
$execSkip = $null
if (-not (Test-SelftestMode 'exec')) {
    $execSkip = "src/kernel/selftest.c has no banix.selftest=exec mode yet (nothing to boot for)"
}

$shellSkip = $null
if (-not (Test-Path -LiteralPath $ShellSrc)) {
    $shellSkip = 'user/shell.c is not in the tree yet (the shell has not landed)'
} elseif (-not (Test-SelftestMode 'shell')) {
    $shellSkip = "user/shell.c exists but src/kernel/selftest.c has no selftest 'shell' mode"
}

# ---- scenarios --------------------------------------------------------------------
# Expect  : positive evidence lines (kernel's own text where possible)
# Absent  : reverse assertions
# Check   : post-boot structural checks; returns @{ Skip = <reason or $null>; Problems = @() }
$scenarios = @(
    [pscustomobject]@{
        Name   = 'pci'
        Cmdline = 'banix.selftest=none'
        Expect = @($kernelAlive, '[pci] total ')
        # Quiet boot: the suite must NOT run. This scenario carries that reverse check
        # (phase5 has a separate 'reverse' scenario; here the quiet boot is already needed
        # for the PCI evidence, so the reverse check rides along).
        Absent = $panicMarkers + @('selftest: ALL PASSED')
        Skip   = $null
        Check  = {
            param($log)
            $p = @()
            $m = [regex]::Match($log, '\[pci\] total (\d+) device\(s\)')
            if (-not $m.Success) {
                $p += 'no kernel "[pci] total N device(s)" line'
            } else {
                $total = [int]$m.Groups[1].Value
                if ($total -lt 3) { $p += "PCI device count $total is below the phase 6 floor of 3" }
                $listed = @([regex]::Matches($log, '\[pci\] [0-9a-f]{2}:[0-9a-f]{2}\.[0-9a-f] ')).Count
                if ($listed -ne $total) { $p += "[pci] printed $listed device line(s) but the total line says $total" }
            }
            if ($log -match 'selftest (pmm|heap|paging|sync|timer|vfs|user|abi|uaccess|kthread): PASS') {
                $p += 'a self-test ran during a banix.selftest=none boot'
            }
            if ($log -notmatch 'selftest: skipped \(banix\.selftest=none\)') {
                $p += 'missing the kernel''s "selftest: skipped (banix.selftest=none)" line'
            }
            return @{ Skip = $null; Problems = $p }
        }
    },
    [pscustomobject]@{
        Name   = 'drivers'
        Cmdline = 'banix.selftest=none'
        Expect = @($kernelAlive, '[rtc] ', '[net] virtio-net ')
        Absent = $panicMarkers
        Skip   = $null
        # A NIC must be attached, otherwise virtio_net_init() can only return -ENOENT and
        # the driver's real bring-up path (feature negotiation, queues, MAC) is never run.
        # SettleSec 0: the extra PCI device makes OVMF slower; an early "log stopped
        # growing" finish would masquerade as a missing keyword.
        Net       = $true
        SettleSec = 0
        Check  = {
            param($log)
            $p = @()
            # Post-boot SKIP: drivers are compiled but kmain may not call them yet.
            if (($log -notmatch '\[rtc\] ') -and ($log -notmatch '\[net\] virtio-net ')) {
                return @{
                    Skip = 'no RTC / virtio probe line in the serial log: the drivers are compiled but not called from kmain yet'
                    Problems = @()
                }
            }
            # RTC: either a decoded timestamp or an explicit "not available" is a valid
            # outcome (a machine without a working CMOS must not fail the gate).
            if ($log -match '\[rtc\] ') {
                if (($log -notmatch '\[rtc\] \d{4}-\d{2}-\d{2} ') -and ($log -notmatch '\[rtc\] not available')) {
                    $p += 'the [rtc] line is neither a timestamp nor an explicit "not available"'
                }
            } else {
                $p += 'missing the kernel [rtc] probe line'
            }
            # virtio: with -Net a NIC is attached, so "up" is required and the MAC must not
            # be all zeros (all-zero MAC = device config was never read). "not present" is
            # only acceptable in a run without -Net.
            if ($log -match '\[net\] virtio-net up, mac=') {
                $mm = [regex]::Match($log, '\[net\] virtio-net up, mac=([0-9a-fA-F:]{17})')
                if ($mm.Success -and ($mm.Groups[1].Value -replace ':', '') -match '^0{12}$') {
                    $p += 'the virtio MAC is all zeros (device config was not read)'
                }
            } elseif ($log -match '\[net\] virtio-net not present') {
                $p += 'virtio-net reported "not present" even though this scenario attaches a NIC (-Net)'
            } else {
                $p += 'missing the kernel "[net] virtio-net up, mac=" probe line'
            }
            return @{ Skip = $null; Problems = $p }
        }
    },
    [pscustomobject]@{
        Name   = 'abi'
        Cmdline = 'banix.selftest=abi'
        # abi mode really launches a Ring 3 program, which negotiates the ABI and prints
        # abi_version=<N> over write(1,...). Both lines are kernel-driven evidence.
        Expect = @($kernelAlive, 'selftest abi: PASS', $expectAbi)
        Absent = $panicMarkers
        Skip   = $null
        Check  = {
            param($log)
            $p = @(); $notes = @()
            if ($log -match 'abi_version mismatch') { $p += 'the user program reported an ABI mismatch' }
            return @{ Skip = $null; Problems = $p }
        }
    },
    [pscustomobject]@{
        Name   = 'exec'
        Cmdline = 'banix.selftest=exec'
        Expect = @($kernelAlive, 'selftest exec: PASS')
        Absent = $panicMarkers
        Skip   = $execSkip
        Check  = {
            param($log)
            $p = @(); $notes = @()
            # Guarded hard assertion: demand the [bex] evidence line ONLY once the mode
            # actually claims success. "selftest exec: PASS" with no [bex] line means a
            # label with nothing behind it -> FAIL. If the PASS line is absent, the generic
            # Expect check decides (the pre-boot SKIP already covers "mode does not exist").
            # The guard exists so a different wording cannot turn this into a false FAIL.
            if (($log -match 'selftest exec: PASS') -and ($log -notmatch '\[bex\]')) {
                $p += 'selftest exec: PASS is present but the boot printed no [bex] evidence line (the exec mode did not report its bring-up)'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name   = 'shell'
        Cmdline = 'banix.selftest=shell'
        Expect = @($kernelAlive, 'selftest shell: PASS')
        Absent = $panicMarkers
        Skip   = $shellSkip
        # SettleSec 0 is REQUIRED for this mode: it spawns a blocking child (SYS_spawn waits
        # for the shell to exit), and while that runs the serial line can legitimately stay
        # silent for longer than the default 8s. Without this the early "log stopped growing"
        # finish kills the boot mid-mode and reports a missing keyword -- a FAIL caused by the
        # harness, not by the kernel. Observed in round 3: the log sat flat at 10683 bytes
        # from 9s and QEMU was killed at 13s, before the mode printed its summary.
        SettleSec = 0
        # When the shell lands, add the external command's OWN output here too (for example
        # the line echo prints, or the shell prompt plus its exit status). Keep it a string
        # the kernel or the command writes, never a bare filename.
        Check  = {
            param($log)
            $p = @(); $notes = @()
            # Same guarded rule as the exec scenario: [shell] is required only when the mode
            # claims success, so a different wording cannot produce a false FAIL.
            if (($log -match 'selftest shell: PASS') -and ($log -notmatch '\[shell\]')) {
                $p += 'selftest shell: PASS is present but the boot printed no [shell] evidence line (the shell mode did not report its bring-up)'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        # The phase 6 end-to-end point: init (Ring 3) -> SYS_spawn -> VFS reads the script
        # -> bex/ELF load -> new address space -> shell -> builtins + redirection.
        # `selftest abi` is used because it really launches the Ring 3 user program, so the
        # line has to come from init's own spawn path.
        #
        # While SYS_spawn still returns ENOSYS (the argv/envp stack layout is not
        # implemented yet) this scenario reports SKIP with the kernel's own reason instead
        # of FAILing -- and it flips to a hard assertion by itself the moment spawn works.
        Name   = 'spawn-e2e'
        Cmdline = 'banix.selftest=abi'
        Expect = @($kernelAlive, 'selftest abi: PASS')
        Absent = $panicMarkers
        Skip   = $null
        Check  = {
            param($log)
            $p = @(); $notes = @()

            if ($log -match 'spawn ENOSYS|SYS_spawn not implemented') {
                return @{
                    Skip = 'SYS_spawn still returns ENOSYS (the argv/envp stack layout is not implemented yet), so the end-to-end point cannot be reached'
                    Problems = @()
                    Notes = @()
                }
            }
            if ($log -match 'init: shell failed, rc=') {
                $p += 'init reported a failed shell spawn (rc<0): the spawn/exec path is broken'
            }

            # The smoke script's own deterministic output (tools/p6-shell-smoke.sh). These
            # are strings the shell/script print, so Limine's echoed cmdline and module list
            # can never produce them. A bare "/" (the pwd line) is deliberately NOT asserted:
            # a single slash matches half the log and would be a textbook false pass.
            if ($log -notmatch 'hello from shell') {
                $p += 'the smoke script''s "hello from shell" line never appeared'
            }
            if ($log -notmatch 'appended') {
                $p += 'the smoke script''s append output ("appended") never appeared'
            }
            if ($log -notmatch 'sh: bogus_cmd: not found') {
                $p += 'the smoke script''s unknown-command line never appeared'
            }
            $redirectedCount = @([regex]::Matches($log, 'redirected')).Count
            if ($redirectedCount -lt 2) {
                $p += ("the redirection output 'redirected' appeared only {0} time(s); after '>' and '>>' the file must show it twice" -f $redirectedCount)
            }

            if ($log -notmatch 'init: shell exited with code 3') {
                $p += 'missing "init: shell exited with code 3" (Ring3 -> SYS_spawn -> VFS -> bex -> shell -> redirects)'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    }
)

# ---- per-scenario coverage audit ---------------------------------------------------
# Round 3 lost a whole bug (copy_str_from_user handing a raw UNALIGNED pointer to
# paging_query_page, which rejects unaligned addresses) because every test used
# page-aligned addresses. Keyword checks cannot see that dimension, so measure it.
#
# STRICTNESS IS THE POINT: only fields the kernel itself labels as user context, plus a
# small allowlist of user-pointer field names on [shell]/[bex] evidence lines. An earlier
# version of this audit scanned every hex token, counted sizes and physical addresses as
# user pointers and reported "present" coverage on a round where every real user pointer
# was page-aligned. A lying audit is worse than no audit, so whenever the evidence does
# not actually show an address this reports ZERO / "not visible" instead of guessing.
function ConvertFrom-HexValue {
    param([string]$Hex)
    $v = [uint64]0
    foreach ($ch in $Hex.ToCharArray()) {
        $d = [int][char]$ch
        if     ($d -ge 48 -and $d -le 57)  { $d = $d - 48 }   # 0-9
        elseif ($d -ge 97 -and $d -le 102) { $d = $d - 87 }   # a-f
        elseif ($d -ge 65 -and $d -le 70)  { $d = $d - 55 }   # A-F
        else   { return $null }
        $v = ($v * 16) + [uint64]$d
    }
    return $v
}

# Only these field names are treated as user pointers. Anything else is counted as
# unclassified and NEVER as coverage.
$auditUserFields = @('entry', 'user_sp', 'stack_top', 'brk', 'argv', 'argv_str', 'arg',
                     'path', 'va', 'uptr', 'user_addr', 'ustr')

function Get-CoverageAudit {
    param([string]$Log, [string]$Name)

    $seen = @{}
    $unclassified = 0

    foreach ($line in ($Log -split "`n")) {
        $isEvidence = ($line -match '^\s*\[(shell|bex)\]')
        $isUserLine = ($line -match 'user_sp=|stack_top=')
        if (-not ($isEvidence -or $isUserLine)) { continue }

        foreach ($m in [regex]::Matches($line, '([A-Za-z_][A-Za-z0-9_]*)=0x([0-9a-fA-F]+)')) {
            $fname = $m.Groups[1].Value.ToLower()
            if ($auditUserFields -notcontains $fname) { $unclassified++; continue }
            $val = ConvertFrom-HexValue -Hex $m.Groups[2].Value
            if ($null -eq $val) { continue }
            if ($val -lt [uint64]0x1000 -or $val -ge [uint64]0x800000000000) { $unclassified++; continue }
            $seen[$fname + '=0x' + $m.Groups[2].Value.ToLower()] = $val
        }
    }

    $unaligned = @($seen.Values | Where-Object { ($_ % 4096) -ne 0 })
    $offsetVisible = (@($seen.Keys | Where-Object { $_ -match '^(argv|argv_str|arg|path|ustr)' }).Count -gt 0)

    Write-Host ("  coverage: user addresses {0} [{1}]" -f $seen.Count, (($seen.Keys | Sort-Object) -join ', ')) -ForegroundColor DarkGray
    Write-Host ("  coverage: {0} page-aligned, {1} unaligned" -f ($seen.Count - $unaligned.Count), $unaligned.Count) -ForegroundColor DarkGray
    if ($unclassified -gt 0) {
        Write-Host ("  coverage: {0} unclassified address(es) on [shell]/[bex] lines - NOT counted as user pointers" -f $unclassified) -ForegroundColor DarkGray
    }
    if (-not $offsetVisible) {
        Write-Host '  coverage: argv/path string OFFSET inside its page -> NOT VISIBLE in this log (it prints the path text, not the pointer) -> that dimension is zero-coverage here' -ForegroundColor Yellow
    }

    if ($seen.Count -eq 0) {
        Write-Host ("  coverage: ZERO -- scenario '{0}' printed no user address at all; alignment is entirely uncovered here" -f $Name) -ForegroundColor Yellow
        return 'no-user-addr'
    }
    if ($unaligned.Count -eq 0) {
        Write-Host ("  coverage: ZERO -- scenario '{0}' exercised only page-aligned user addresses; an unaligned-pointer defect would be invisible here" -f $Name) -ForegroundColor Yellow
        return 'ZERO-unaligned'
    }
    Write-Host ("  coverage: present -- scenario '{0}' exercised {1} unaligned user address(es)" -f $Name, $unaligned.Count) -ForegroundColor Green
    return ("{0}-unaligned" -f $unaligned.Count)
}

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase6] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

# QEMU is serialized WITHIN this run, but nothing here kills QEMU it does not own: the
# policy is boottest.ps1's (tools/boottest.ps1:363-381) and the implementation is the
# Invoke-StaleQemuReap defined near the top of THIS file (default: kill nothing;
# -ReapStaleQemu reaps only processes older than -StaleAgeSec, printing pid + age).
# NOTE: an earlier version of this comment said "see qemu-reap.ps1" -- that file never
# existed, and there is no shared helper to dot-source: the reaper is inlined on purpose
# (see the note above Invoke-StaleQemuReap for why).
Invoke-StaleQemuReap -Enabled:$ReapStaleQemu -StaleAgeSec $StaleAgeSec -Label 'phase6-selftest.ps1/start'

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase6] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()
# Per-scenario coverage tag, filled by Get-CoverageAudit; printed in the coverage table.
$coverageTags = @{}

foreach ($s in $selected) {
    Write-Host ''
    Write-Host "================ scenario: $($s.Name) ================" -ForegroundColor Cyan
    Write-Host "  cmdline: $($s.Cmdline)"

    if ($s.Skip) {
        Write-Host "  scenario $($s.Name): SKIP -- $($s.Skip)" -ForegroundColor Yellow
        $results += [pscustomobject]@{ Name = $s.Name; State = 'SKIP'; Detail = $s.Skip }
        continue
    }

    # ---- build (with one retry if the shared build\obj directory was raced) --------
    $blog = Join-Path $env:TEMP ("banix-phase6-build-{0}-{1}.log" -f $s.Name, $LogTag)
    $bcode = 1
    for ($attempt = 1; $attempt -le 2; $attempt++) {
        if (Test-Path -LiteralPath $blog) { Remove-Item -LiteralPath $blog -Force }
        & powershell -NoProfile -ExecutionPolicy Bypass -File $BuildScript -Cmdline $s.Cmdline *> $blog
        $bcode = $LASTEXITCODE
        if ($bcode -eq 0) { break }

        $tail = ''
        if (Test-Path -LiteralPath $blog) { $tail = (Get-Content -LiteralPath $blog -Raw) }
        # "can't create ... No such file or directory" means two builders used build\obj at
        # the same time. That is an orchestration race, not a code defect: retry once.
        if ($attempt -eq 1 -and $tail -match "can't create .*No such file or directory") {
            Write-Host '  build hit the shared object-directory race; retrying once' -ForegroundColor Yellow
            continue
        }
        break
    }
    if ($bcode -ne 0) {
        Write-Host "  BUILD FAILED (exit $bcode), tail of log:" -ForegroundColor Red
        if (Test-Path -LiteralPath $blog) {
            Get-Content -LiteralPath $blog -Tail 25 | ForEach-Object { Write-Host "    $_" }
        }
        $results += [pscustomobject]@{ Name = $s.Name; State = 'FAIL'; Detail = 'build failed' }
        continue
    }
    Write-Host '  build OK' -ForegroundColor DarkGray

    # ---- boot ---------------------------------------------------------------------
    # Same reason as $blog/$tlog: build\gate can be shared, so the name carries the shard
    # tag -- otherwise two runs of the same scenario pre-delete each other's serial log.
    # run-gate.ps1 copies it with the glob 'p6-*.log', which still matches a tagged name.
    $slog = Join-Path $GateDir ("p6-{0}-{1}.log" -f $s.Name, $LogTag)
    if (Test-Path -LiteralPath $slog) { Remove-Item -LiteralPath $slog -Force }

    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase6-test-{0}-{1}.log" -f $s.Name, $LogTag)
    if (Test-Path -LiteralPath $tlog) { Remove-Item -LiteralPath $tlog -Force }

    # Optional per-scenario QEMU switches. -Net attaches a virtio NIC; without it the driver
    # can only ever report "not present", so the drivers scenario would never exercise its
    # real bring-up path. -SettleSec 0 turns off the "log length stopped growing" early
    # finish for that scenario: with an extra PCI device OVMF takes longer, and an early
    # kill would show up as a missing keyword instead of the truth.
    $bootArgs = @('-Expect', $expectArg, '-TimeoutSec', $TimeoutSec, '-SerialLog', $slog)
    if (($s.PSObject.Properties.Name -contains 'Net') -and $s.Net) { $bootArgs += '-Net' }
    if (($s.PSObject.Properties.Name -contains 'SettleSec') -and $null -ne $s.SettleSec) {
        $bootArgs += @('-SettleSec', [string]$s.SettleSec)
    }

    & powershell -NoProfile -ExecutionPolicy Bypass -File $BootTest @bootArgs *> $tlog
    $tcode = $LASTEXITCODE

    $detail = ''
    if (Test-Path -LiteralPath $tlog) {
        $lines = Get-Content -LiteralPath $tlog
        $lines | Where-Object { $_ -match 'RESULT:|MISSING:' } | ForEach-Object { Write-Host "  $($_.Trim())" }
        $miss = ($lines | Where-Object { $_ -match 'MISSING:' } | Select-Object -Last 1)
        if ($miss) { $detail = $miss.Trim() } elseif ($tcode -ne 0) { $detail = "boottest exit $tcode" }
    } else {
        $detail = 'no boottest output'
    }

    # ---- independent re-read of the raw serial log --------------------------------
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

    $problems = @()

    # Rule 2 of the header: without the kernel-alive line, nothing else is trustworthy.
    if ($clean -notmatch [regex]::Escape($kernelAlive)) {
        $problems += 'the serial log has no "[limine] base revision : " line - it looks like Limine-only output, so no other keyword can be trusted'
    }

    # ...and the kernel must have been booted with THIS scenario's cmdline. If the image
    # was not rebuilt (or the rebuild silently kept the old limine.conf), the scenario
    # would be testing something else entirely while still printing PASS.
    $cmdRe = '\[limine\] cmdline\s*:\s*' + [regex]::Escape($s.Cmdline)
    if ($clean -notmatch $cmdRe) {
        $problems += "the kernel's own cmdline line does not show '$($s.Cmdline)' - the image was probably not rebuilt for this scenario"
    }

    # Reverse assertions always apply, even on a SKIP.
    foreach ($a in $s.Absent) {
        if ($clean -match [regex]::Escape($a)) { $problems += "must NOT contain: $a" }
    }

    # Scenario-specific checks (may decide to SKIP).
    $skipReason = $null
    $r = & $s.Check $clean
    if ($r.Skip) { $skipReason = $r.Skip }
    $problems += @($r.Problems)
    # Notes are printed as information only and never counted as failures: another
    # mode's wording must not make this gate report a false FAIL.
    $notes = @()
    if ($r.ContainsKey('Notes')) { $notes = @($r.Notes) }
    foreach ($n in $notes) { Write-Host "  NOTE: $n" -ForegroundColor DarkGray }

    # Coverage audit runs for every scenario, SKIPs included: a skipped feature is exactly
    # the case where a dimension has no coverage at all.
    $coverageTags[$s.Name] = Get-CoverageAudit -Log $clean -Name $s.Name

    if ($skipReason) {
        if ($problems.Count -gt 0) {
            foreach ($p in $problems) { Write-Host "  PROBLEM: $p" -ForegroundColor Red }
            Write-Host "  scenario $($s.Name): FAIL -- $($problems -join '; ')" -ForegroundColor Red
            $results += [pscustomobject]@{ Name = $s.Name; State = 'FAIL'; Detail = ($problems -join '; ') }
        } else {
            Write-Host "  scenario $($s.Name): SKIP -- $skipReason" -ForegroundColor Yellow
            $results += [pscustomobject]@{ Name = $s.Name; State = 'SKIP'; Detail = $skipReason }
        }
        continue
    }

    # Positive expectations (only when the scenario is not skipped).
    foreach ($e in $s.Expect) {
        if ($clean -notmatch [regex]::Escape($e)) { $problems += "missing evidence: $e" }
    }

    if ($tcode -eq 0 -and $problems.Count -eq 0) {
        Write-Host "  scenario $($s.Name): PASS" -ForegroundColor Green
        $results += [pscustomobject]@{ Name = $s.Name; State = 'PASS'; Detail = '' }
    } else {
        if ($problems.Count -gt 0) {
            foreach ($p in $problems) { Write-Host "  PROBLEM: $p" -ForegroundColor Red }
            $detail = $problems -join '; '
        }
        Write-Host "  scenario $($s.Name): FAIL -- $detail" -ForegroundColor Red
        $results += [pscustomobject]@{ Name = $s.Name; State = 'FAIL'; Detail = $detail }
    }
}

Invoke-StaleQemuReap -Enabled:$ReapStaleQemu -StaleAgeSec $StaleAgeSec -Label 'phase6-selftest.ps1/end'

$failed = @($results | Where-Object { $_.State -eq 'FAIL' })
$passed = @($results | Where-Object { $_.State -eq 'PASS' })
$skipped = @($results | Where-Object { $_.State -eq 'SKIP' })

Write-Host ''
Write-Host '================ phase 6 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $tail = if ($r.Detail) { "  <- $($r.Detail)" } else { '' }
    $colour = switch ($r.State) { 'PASS' { 'Green' } 'SKIP' { 'Yellow' } default { 'Red' } }
    Write-Host ("  {0,-10} {1}{2}" -f $r.Name, $r.State, $tail) -ForegroundColor $colour
}
Write-Host ''
Write-Host '================ phase 6 coverage audit ================' -ForegroundColor Cyan
$zeroCov = @()
foreach ($r in $results) {
    $tag = ''
    if ($coverageTags.ContainsKey($r.Name)) { $tag = $coverageTags[$r.Name] }
    if ($tag -eq '' ) { $tag = 'n/a' }
    if ($tag -match 'ZERO|no-user-addr') { $zeroCov += $r.Name }
    $covColour = if ($tag -match 'unaligned' -and $tag -notmatch 'ZERO') { 'Green' } else { 'Yellow' }
    Write-Host ("  {0,-10} {1}" -f $r.Name, $tag) -ForegroundColor $covColour
}
Write-Host ''
if ($zeroCov.Count -gt 0) {
    Write-Host ("  ALIGNMENT/BOUNDARY COVERAGE: ZERO in {0}/{1} scenario(s): {2}" -f $zeroCov.Count, $results.Count, ($zeroCov -join ', ')) -ForegroundColor Yellow
    Write-Host '  A table of PASS rows above says NOTHING about unaligned user pointers or about a' -ForegroundColor Yellow
    Write-Host '  string whose NUL sits at a page end. If SYS_spawn/copy_str_from_user was just' -ForegroundColor Yellow
    Write-Host '  changed in that area, require a case that lands mid-page (e.g. stack_top - 8) --' -ForegroundColor Yellow
    Write-Host '  a newly added regression test should move this line from ZERO to "present".' -ForegroundColor Yellow
} else {
    Write-Host '  ALIGNMENT/BOUNDARY COVERAGE: present in every scenario' -ForegroundColor Green
}
Write-Host ''
Write-Host ("  serial logs: {0}" -f $GateDir)
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host ("phase 6 acceptance: {0} PASS, {1} SKIP, 0 FAIL" -f $passed.Count, $skipped.Count) -ForegroundColor Green
    exit 0
} else {
    Write-Host ("phase 6 acceptance: {0} FAIL, {1} PASS, {2} SKIP" -f $failed.Count, $passed.Count, $skipped.Count) -ForegroundColor Red
    exit 1
}
