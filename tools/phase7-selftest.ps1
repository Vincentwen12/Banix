#requires -Version 5.1
<#
    Banix phase 7 acceptance: page-fault handling (fixup + demand paging), fork/wait
    semantics, pipes, and the phase 7 shell (sequences, $?, variables, quotes, PATH).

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

    Four rules keep that from happening here:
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

      4. bare/ambiguous tokens are asserted as ORDERED, LINE-ANCHORED SEQUENCES, never
         as loose substrings (a lone `21`, `one` or `two` matches half the log).

    ------------------------------------------------------------------ SKIP semantics
    Phase 7 lands in pieces. A feature that is not in the tree must make the gate report SKIP
    with a reason (never FAIL, never a silent pass) so this script stays usable:
      fault / demand / fork / shell  SKIP unless src/kernel/selftest.c has that mode
      shell / pipe  additionally SKIP unless tools/p7-shell-smoke.sh exists


    A SKIP relaxes only the POSITIVE expectations; the reverse assertions always apply.

    ------------------------------------------------------------------ dimension audit
    Phase 6 audited one dimension -- page-offset alignment -- and it found a real bug that
    every keyword assertion had missed. Phase 7 adds three more that are equally easy to
    fake a green on, and each is classified from EVIDENCE, never from intent:
      alignment  which user addresses were exercised, and were any unaligned?
      fixup      did a fault really go through the exception table?   (pf_stats.fixups)
      demand     did a fault really resolve on demand?                (faults/user_resolved)
      fork-phys  does the same VA map different physical pages?       (va=/phys= pairs)
    A dimension the kernel does not print is reported as not-observable, i.e. ZERO
    coverage. Widening the extraction to make it look covered would be worse than having
    no audit at all.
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
        Write-Host "[phase7] ERROR: missing required file: $f" -ForegroundColor Red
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
    Write-Host "[phase7] ERROR: cannot parse BANIX_SYSCALL_ABI_VERSION from $SyscallHdr" -ForegroundColor Red
    exit 2
}
$expectAbi = "abi_version=$abiVersion"
Write-Host "[phase7] expecting ABI version $abiVersion (parsed from include/banix/syscall.h)"

# Kernel-alive guard: printed by the kernel's bootinfo_dump, never by Limine.
$kernelAlive = '[limine] base revision : '

# Reverse assertions shared by every scenario.
$panicMarkers = @('panic:', 'CRASH DUMP', 'exception 0x')

# ---- source detection: a mode that is not landed yet must SKIP, not FAIL -------------
# Phase 7 lands in pieces (pf/fixup, demand paging, fork, pipes, shell). A scenario whose
# mode does not exist in selftest.c reports SKIP with the reason instead of FAILing, so the
# gate stays usable throughout -- the same rule phase 6 used for exec/shell.
function Test-SelftestMode {
    param([string]$Mode)
    $sc = Join-Path $Root 'src\kernel\selftest.c'
    if (-not (Test-Path -LiteralPath $sc)) { return $false }
    $txt = [System.IO.File]::ReadAllText($sc)
    return [bool]($txt -match ('str_eq\(val,\s*"' + [regex]::Escape($Mode) + '"'))
}

$modeSkip = @{}
foreach ($m in @('fault', 'demand', 'fork', 'shell', 'all', 'none')) {
    $modeSkip[$m] = $null
    if (-not (Test-SelftestMode -Mode $m)) {
        $modeSkip[$m] = "src/kernel/selftest.c has no banix.selftest=$m mode yet (nothing to boot for)"
    }
}

# ll is the DEFAULT path (when no str_eq matches, the kernel runs everything), NOT a
# str_eq mode -- so it is always available. Detecting it with the same helper would SKIP the
# regression scenario on every single run; dry-running the detector is what caught that.
$modeSkip['all'] = $null

# The two shell-driven scenarios only mean something once the smoke script is on disk; the
# assertions below are copied from its header, so a missing script means SKIP, not FAIL.
$smokeHost = Join-Path $Root 'tools\p7-shell-smoke.sh'
if (-not (Test-Path -LiteralPath $smokeHost)) {
    if (-not $modeSkip['shell']) { $modeSkip['shell'] = 'tools/p7-shell-smoke.sh is missing' }
}
# ---- scenarios ----------------------------------------------------------------------
# Every predicate below comes from one of three places, never from invention:
#   (a) tools/p7-shell-smoke.sh's "Expected serial output" header (the AUTHORITATIVE
#       source for the shell/pipe strings -- an assertion that fails because of wording
#       hides the real result, so the wording is copied, not guessed);
#   (b) the task's acceptance table (EFAULT without panic, exit 139, faults>0 &&
#       user_resolved>0, bare exit codes, 127 for an unknown command);
#   (c) the kernel's own [tag]-prefixed lines.
# Bare/ambiguous tokens (a lone "21", "one", "two") are never asserted as substrings: they
# match half the log and would be textbook false passes. They are asserted as ORDERED LINES
# instead -- exact line equality, in order, but deliberately NOT adjacent.
#
# REPAIRED INSTRUMENT (round 8): the first version required the lines to be adjacent. That
# can never pass for a working implementation, because the kernel legitimately interleaves
# its own lines (sys_spawn / sys_exec / [fork]) between two user-program outputs whenever the
# shell spawns an external command. Round 8's log had all 17 expected lines present in the
# documented order, separated by kernel lines at every external command -- the adjacency
# requirement is what failed, not the shell. Same class as the EFAULT repair: fix the
# instrument, never the feature.
function Test-OrderedLines {
    param([string]$Log, [string[]]$Want)
    $lines = @($Log -split "`n" | ForEach-Object { $_.Trim() })
    $i = 0
    foreach ($w in $Want) {
        $found = $false
        while ($i -lt $lines.Count) {
            if ($lines[$i] -ceq $w) { $found = $true; $i++; break }
            $i++
        }
        if (-not $found) { return $false }
    }
    return $true
}
$pipeSequence  = @('21', '21', 'Banix phase 5 rootfs')
$shellSequence = @('one', 'two', 'and-ok')

$scenarios = @(
    [pscustomobject]@{
        Name    = 'fault'
        Cmdline = 'banix.selftest=fault'
        Expect  = @($kernelAlive, 'selftest fault: PASS')
        # NOT $panicMarkers: this scenario's WHOLE PURPOSE is to provoke exceptions, so the
        # plain "exception 0x" marker is a broken instrument here -- arch-cpu's correct
        # user-mode diagnostic ("[idt] user exception 0x06 (#UD) ... -> SIGSEGV (no panic)")
        # would trip it, i.e. no correct implementation could ever pass. The panic path is
        # forbidden through its own contract form plus the positive kernel_panic=0 check in
        # the Check below (both stricter than a missing substring).
        Absent  = @('panic:', 'CRASH DUMP')
        Skip    = $modeSkip['fault']
        Check   = {
            param($log)
            $p = @(); $notes = @()

            # 1) A bad user pointer must come back as EFAULT, not as a kernel panic. The
            #    reverse assertion (no panic markers) is already applied by the caller.
            #
            #    REPAIRED INSTRUMENT (approved by the Lead after round 7): the previous
            #    predicate looked for the literal token "EFAULT", but the kernel prints the
            #    numeric code (-8). It could therefore NEVER pass -- a broken instrument, not
            #    a criterion, so fixing it is not a relaxation.
            #    The EFAULT contract is anchored on the direct-asm line, which is worded
            #    deterministically and carries its own expected value:
            #        [fault] uaccess_copy_asm(unmapped) -> -8 (want -8); fixups 0 -> 1
            if ($log -notmatch 'uaccess_copy_asm\(unmapped\) -> -8 \(want -8\)') {
                $p += 'the direct-asm path did not report the EFAULT contract "-8 (want -8)" for an unmapped user pointer'
            }

            #    The three invalid-pointer cases print through copy_from_user. Until the
            #    kprintf format bug (task-62: "%-16s" is not consumed, which shifts every
            #    later %ld) is fixed, their NUMBERS are shifted garbage -- a printing
            #    artifact that looks like a functional failure. So: while that bug is
            #    visible, only require the lines to exist and say the numbers are not
            #    trustworthy; once it is gone, demand -8 on each of them (auto-tightening).
            $cfu = @([regex]::Matches($log, '\[fault\] copy_from_user\('))
            if ($cfu.Count -eq 0) {
                $p += 'no "[fault] copy_from_user(...)" evidence line at all for the invalid-pointer cases'
            } elseif ($log -match '%-16s') {
                $notes += ("EVIDENCE NOT TRUSTWORTHY for {0} copy_from_user line(s): kprintf printed ""%-16s"" literally and did not consume its argument, so every later %ld is shifted (task-62). Their -8 values cannot be read off this log yet" -f $cfu.Count)
            } else {
                $bad = @([regex]::Matches($log, '\[fault\] copy_from_user\([^)]*\) -> (?!-8\b)'))
                if ($bad.Count -gt 0) {
                    $p += ("{0} copy_from_user invalid-pointer case(s) did not return -8" -f $bad.Count)
                }
            }

            # 2) The user out-of-bounds case must terminate with 128+SIGSEGV = 139. The
            #    wording of the reporting line is not guessed: accept any line that pairs an
            #    exit/segv keyword with 139, and say so precisely when nothing does.
            if ($log -notmatch '(?mi)^.*(exit|segv|signal|terminat).*139') {
                $p += 'no line pairs an exit/segv keyword with 139 (the 128+SIGSEGV contract for an out-of-bounds user access)'
            }

            # 3) "Did it really go through the fixup table?" -- only claimable if the kernel
            #    printed the counter. Does not print it -> the dimension is NOT observable,
            #    and that is reported as such rather than glossed over.
            # Extract ONLY from the [pf]-tagged summary line. The before/after counters sit on
            # a DIFFERENT tag on purpose (the kernel's design), so a whole-log scan would
            # read the "before" zeros and report a false ZERO on the one dimension that
            # matters -- the trap the Lead flagged when pinning the format.
            $pfLine = ''
            foreach ($ln in ($log -split "`n")) { if ($ln -match '^\s*\[pf\]') { $pfLine = $ln } }
            $fx = [regex]::Match($pfLine, 'fixups=(\d+)')
            if (-not $fx.Success) {
                $notes += 'fixup dimension NOT OBSERVABLE: no "fixups=<n>" counter in this log -> zero coverage for "really went through fixup"'
            } elseif ([int]$fx.Groups[1].Value -le 0) {
                $p += ("a bad user pointer returned EFAULT but the fixup counter is 0 (fixups={0})" -f $fx.Groups[1].Value)
            }

            # 4) Forbid the PANIC through its own contract form, not through the word
            #    "exception". The panic path prints "exception 0x.. (#..) error=0x.."; the
            #    user-mode diagnostic does not carry the error= field. Verified both ways:
            #    a real panic log is still caught, the correct diagnostic is not.
            if ($log -match 'exception 0x[0-9a-fA-F]+ \(#\w+\) error=0x') {
                $p += 'the panic-contract exception form appeared ("exception .. (#..) error=0x.."), so the kernel took the panic path'
            }

            # 5) Positive evidence that no KERNEL-mode fault happened -- stronger than
            #    "some string is absent", and it is the counter the kernel already prints.
            $kp = [regex]::Match($pfLine, 'kernel_panic=(\d+)')
            if (-not $kp.Success) {
                $notes += 'kernel_panic counter absent -> "no kernel-mode fault" cannot be positively asserted from this log'
            } elseif ([int]$kp.Groups[1].Value -ne 0) {
                $p += ("kernel_panic={0}, so a kernel-mode fault did occur" -f $kp.Groups[1].Value)
            }

            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name    = 'demand'
        Cmdline = 'banix.selftest=demand'
        Expect  = @($kernelAlive, 'selftest demand: PASS')
        Absent  = $panicMarkers
        Skip    = $modeSkip['demand']
        Check   = {
            param($log)
            $p = @(); $notes = @()

            # Demand paging must be PROVEN, not assumed: "the access succeeded" is also true
            # of an implementation that maps everything up front (the phase 6 lesson about
            # convenient values). The counters are the decisive evidence.
            # Same rule as the fault scenario: [pf]-tagged line only, because the
            # before/after line carries zeros under a different tag.
            $pfLine = ''
            foreach ($ln in ($log -split "`n")) { if ($ln -match '^\s*\[pf\]') { $pfLine = $ln } }
            $f = [regex]::Match($pfLine, 'faults=(\d+)')
            $r = [regex]::Match($pfLine, 'user_resolved=(\d+)')
            if (-not $f.Success -or -not $r.Success) {
                $p += 'the demand-paging counters are missing: expected "faults=<n>" and "user_resolved=<n>" (without them "demand paging happened" is unprovable)'
                $notes += 'demand dimension NOT OBSERVABLE in this log -> zero coverage unless the counters are printed'
            } else {
                if ([int]$f.Groups[1].Value -le 0) { $p += ("faults={0}, so no page fault happened at all" -f $f.Groups[1].Value) }
                if ([int]$r.Groups[1].Value -le 0) { $p += ("user_resolved={0}, so no user fault was resolved on demand (a pre-mapped implementation would look the same)" -f $r.Groups[1].Value) }
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name    = 'fork'
        Cmdline = 'banix.selftest=fork'
        Expect  = @($kernelAlive, 'selftest fork: PASS')
        Absent  = $panicMarkers
        Skip    = $modeSkip['fork']
        Check   = {
            param($log)
            $p = @(); $notes = @()
            if ($log -notmatch '\[fork\]') {
                $p += 'selftest fork: PASS but the boot printed no [fork] evidence line (a label with nothing behind it)'
            }
            # "Same VA in parent and child maps different physical pages" can only be judged
            # if the kernel prints VA/phys pairs. If it does not, say so -- do not assume.
            $vaPairs = @{}
            foreach ($m in [regex]::Matches($log, 'va=0x([0-9a-fA-F]+)\D+phys=0x([0-9a-fA-F]+)')) {
                $va = $m.Groups[1].Value.ToLower()
                if (-not $vaPairs.ContainsKey($va)) { $vaPairs[$va] = @{} }
                $vaPairs[$va][$m.Groups[2].Value.ToLower()] = $true
            }
            $shared = @($vaPairs.Keys | Where-Object { $vaPairs[$_].Count -ge 2 })
            if ($vaPairs.Count -eq 0) {
                $notes += 'parent/child phys dimension NOT OBSERVABLE: no "va=0x.. phys=0x.." pairs in this log -> zero coverage for "same VA maps different physical pages"'
            } elseif ($shared.Count -eq 0) {
                $p += 'the log prints va/phys pairs but no VA maps to two different physical pages, so the isolation claim is not demonstrated'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name      = 'pipe'
        Cmdline   = 'banix.selftest=shell'
        Expect    = @($kernelAlive, 'selftest shell: PASS')
        Absent    = $panicMarkers
        Skip      = $modeSkip['shell']
        SettleSec = 0
        Check     = {
            param($log)
            $p = @(); $notes = @()
            if (-not (Test-OrderedLines -Log $log -Want $pipeSequence)) {
                $p += 'the pipe sequence is missing: the lines "21" / "21" / "Banix phase 5 rootfs" in that order (cat /etc/motd | wc -c, then wc -c < /etc/motd, then head -n 1)'
            }
            if ($log -notmatch 'grep-hit-rc=0')   { $p += 'grep hit did not report exit status 0' }
            if ($log -notmatch 'grep-miss-rc=1')  { $p += 'grep miss did not report exit status 1' }
            if ($log -notmatch 'p7-smoke-ok')     { $p += 'the smoke script did not reach its final marker (p7-smoke-ok)' }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name      = 'shell'
        Cmdline   = 'banix.selftest=shell'
        Expect    = @($kernelAlive, 'selftest shell: PASS')
        Absent    = $panicMarkers
        Skip      = $modeSkip['shell']
        # This mode spawns blocking children, so the serial line can legitimately be silent
        # for longer than the default settle window; an early "output finished" verdict
        # would be the harness's fault, not the kernel's (phase 6 self-report).
        SettleSec = 0
        Check     = {
            param($log)
            $p = @(); $notes = @()
            if (-not (Test-OrderedLines -Log $log -Want $shellSequence)) { $p += 'the ";" sequence is missing: the lines one / two / and-ok in that order' }
            if ($log -notmatch 'or-ok')        { $p += '"||" did not run the right-hand side after a failure' }
            if ($log -notmatch 'status=1')     { $p += '$? did not hold the raw exit code of the previous command (expected status=1)' }
            if ($log -notmatch 'var=hello')    { $p += 'variable assignment/expansion (var=$X) did not work' }
            if ($log -notmatch 'quoted=hello world') { $p += 'quoted argument was not preserved (quoted=hello world)' }
            if ($log -notmatch 'sh: nosuchcmd_xyz: not found') { $p += 'an unknown command did not report "sh: nosuchcmd_xyz: not found"' }
            if ($log -notmatch 'rc=127')       { $p += 'an unknown command did not yield exit status 127' }
            # The `selftest=shell` path does NOT go through init: init spawns only the phase 6
            # smoke script, and it is the kernel-side st_shell that launches /bin/p7-smoke.sh.
            # So the end-to-end assertion for THIS path is that spawn line -- asserting
            # "init: shell exited with code 3" here would have failed on MY premise, not on
            # the kernel. (Confirmed in the source before the run: selftest.c st_shell vs
            # user/init.c, which is why this is an amendment rather than a code bug.)
            if ($log -notmatch '\[shell\] p7-smoke\.sh present') {
                $p += 'st_shell did not report "/bin/p7-smoke.sh present" (the p7 smoke script is not wired into the initramfs)'
            }
            if ($log -notmatch '\[shell\].*p7-smoke\.sh.*rc=3') {
                $p += 'missing the st_shell end-to-end line "[shell] spawn(shell, argv=[/bin/p7-smoke.sh]) rc=3 setup_ok=1 (want rc=3)"'
            }
            if ($log -match 'init: shell exited with code 3') {
                $notes += 'init also spawned a shell script and exited 3'
            } else {
                $notes += 'the init-path line "init: shell exited with code 3" is absent here, which is EXPECTED: this cmdline never runs init'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        Name    = 'regress'
        Cmdline = 'banix.selftest=all'
        Expect  = @($kernelAlive, 'selftest: ALL PASSED')
        Absent  = $panicMarkers
        Skip    = $modeSkip['all']
        Check   = {
            param($log)
            $p = @(); $notes = @()
            if ($log -match 'selftest: FAILED') { $p += 'the full suite reported FAILED (a phase 2..6 subtest regressed)' }
            if ($log -match 'selftest \w[\w-]*: FAIL') { $p += 'a named subtest reported FAIL in the full run' }
            # Informational: this cmdline DOES run init, so the phase 6 end-to-end point is
            # observable here (it must not be asserted in the shell/pipe scenarios, which
            # never run init).
            if ($log -match 'init: shell exited with code 3') {
                $notes += 'init spawned /bin/p6-smoke.sh and exited 3 (the phase 6 end-to-end point still holds in the full run)'
            } else {
                $notes += 'the init-path line "init: shell exited with code 3" did not appear in the full run'
            }
            return @{ Skip = $null; Problems = $p; Notes = $notes }
        }
    },
    [pscustomobject]@{
        # The quiet-boot guard: the ONLY thing that catches "the suite ran when it was told
        # not to". banix.selftest=none must skip every subtest, so the run must show the
        # kernel's own skip line AND must not contain a single "selftest <x>: PASS".
        # Without this scenario a regression that ignores the cmdline (and therefore boots
        # an acceptance run unintended) would be invisible.
        Name    = 'quiet'
        Cmdline = 'banix.selftest=none'
        Expect  = @($kernelAlive, 'selftest: skipped (banix.selftest=none)')
        Absent  = $panicMarkers
        Skip    = $modeSkip['none']
        Check   = {
            param($log)
            $p = @(); $notes = @()
            if ($log -match 'selftest: ALL PASSED') { $p += 'the full suite ran even though the cmdline said not to' }
            $ran = @([regex]::Matches($log, 'selftest [\w-]+: PASS'))
            if ($ran.Count -gt 0) {
                $p += ("the suite was told to skip but {0} subtest(s) reported PASS (e.g. '{1}')" -f $ran.Count, $ran[0].Value)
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

# ---- phase 7 dimension audit ---------------------------------------------------------
# Phase 6 audited ONE dimension (page-offset/alignment) and it paid for itself. Phase 7
# adds three more that are just as easy to fake a green on, so each is classified from
# evidence, never from intent:
#   fixup        : "did the fault really go through the exception table?"  <- pf_stats.fixups
#   demand       : "did it really fault and resolve on demand?"            <- faults/user_resolved
#   fork-phys    : "does the same VA map different physical pages?"        <- va=/phys= pairs
# A dimension the kernel does not print is reported as NOT-OBSERVABLE, i.e. zero coverage.
# Widening the extraction to make it look covered would be worse than no audit at all
# (the phase 6 lesson: a lying audit is worse than no audit).
function Get-DimensionAudit {
    param([string]$Log, [string]$Name)

    $d = [ordered]@{}

    # alignment: counted fields are only those the kernel labels as user context
    $seen = @{}
    foreach ($line in ($Log -split "`n")) {
        $isEvidence = ($line -match '^\s*\[(shell|bex|pf|fork)\]')
        $isUserLine = ($line -match 'user_sp=|stack_top=')
        if (-not ($isEvidence -or $isUserLine)) { continue }
        foreach ($m in [regex]::Matches($line, '([A-Za-z_][A-Za-z0-9_]*)=0x([0-9a-fA-F]+)')) {
            $fname = $m.Groups[1].Value.ToLower()
            if ($auditUserFields -notcontains $fname) { continue }
            $val = ConvertFrom-HexValue -Hex $m.Groups[2].Value
            if ($null -eq $val) { continue }
            if ($val -lt [uint64]0x1000 -or $val -ge [uint64]0x800000000000) { continue }
            $seen[$fname + '=0x' + $m.Groups[2].Value.ToLower()] = $val
        }
    }
    $un = @($seen.Values | Where-Object { ($_ % 4096) -ne 0 })
    if ($seen.Count -eq 0) { $d['alignment'] = 'not-observable' }
    elseif ($un.Count -eq 0) { $d['alignment'] = 'ZERO' }
    else { $d['alignment'] = ("covered({0})" -f $un.Count) }

    # Counters come ONLY from the [pf]-tagged summary line. The before/after counters carry
    # a different tag on purpose, so a whole-log scan would pick up the zeros from "before"
    # and report a false ZERO for this dimension -- exactly the trap to avoid here.
    $pfLine = ''
    foreach ($ln in ($Log -split "`n")) { if ($ln -match '^\s*\[pf\]') { $pfLine = $ln } }

    # fixup: a nonzero hit counter is the only proof that the exception table was used
    $fx = [regex]::Match($pfLine, 'fixups=(\d+)')
    if (-not $fx.Success) { $d['fixup'] = 'not-observable' }
    elseif ([int]$fx.Groups[1].Value -gt 0) { $d['fixup'] = ("covered(fixups={0})" -f $fx.Groups[1].Value) }
    else { $d['fixup'] = 'ZERO(fixups=0)' }

    # demand paging: "the access worked" is also true of a pre-mapped implementation, so
    # only faults>0 AND user_resolved>0 counts as covered
    $f = [regex]::Match($pfLine, 'faults=(\d+)')
    $r = [regex]::Match($pfLine, 'user_resolved=(\d+)')
    if (-not $f.Success -or -not $r.Success) { $d['demand'] = 'not-observable' }
    elseif (([int]$f.Groups[1].Value -gt 0) -and ([int]$r.Groups[1].Value -gt 0)) {
        $d['demand'] = ("covered(faults={0},resolved={1})" -f $f.Groups[1].Value, $r.Groups[1].Value)
    } else {
        $d['demand'] = ("ZERO(faults={0},resolved={1})" -f $f.Groups[1].Value, $r.Groups[1].Value)
    }

    # fork isolation: only judgeable if the kernel prints VA/phys pairs
    $pairs = @{}
    foreach ($m in [regex]::Matches($Log, 'va=0x([0-9a-fA-F]+)\D+phys=0x([0-9a-fA-F]+)')) {
        $va = $m.Groups[1].Value.ToLower()
        if (-not $pairs.ContainsKey($va)) { $pairs[$va] = @{} }
        $pairs[$va][$m.Groups[2].Value.ToLower()] = $true
    }
    if ($pairs.Count -eq 0) { $d['fork-phys'] = 'not-observable' }
    elseif (@($pairs.Keys | Where-Object { $pairs[$_].Count -ge 2 }).Count -gt 0) { $d['fork-phys'] = 'covered' }
    else { $d['fork-phys'] = 'ZERO(no VA maps to two physical pages)' }

    Write-Host ("  dimensions [{0}]: alignment={1} fixup={2} demand={3} fork-phys={4}" -f $Name, $d['alignment'], $d['fixup'], $d['demand'], $d['fork-phys']) -ForegroundColor DarkGray
    return $d
}

$selected = @($scenarios | Where-Object { -not $Only -or $_.Name -eq $Only })
if ($selected.Count -eq 0) {
    $names = ($scenarios | ForEach-Object { $_.Name }) -join ', '
    Write-Host "[phase7] ERROR: -Only '$Only' matched no scenario. Available: $names" -ForegroundColor Red
    exit 2
}

# QEMU is serialized WITHIN this run, but nothing here kills QEMU it does not own: the
# policy is boottest.ps1's (tools/boottest.ps1:363-381) and the implementation is the
# Invoke-StaleQemuReap defined near the top of THIS file (default: kill nothing;
# -ReapStaleQemu reaps only processes older than -StaleAgeSec, printing pid + age).
# NOTE: an earlier version of this comment said "see qemu-reap.ps1" -- that file never
# existed, and there is no shared helper to dot-source: the reaper is inlined on purpose
# (see the note above Invoke-StaleQemuReap for why).
Invoke-StaleQemuReap -Enabled:$ReapStaleQemu -StaleAgeSec $StaleAgeSec -Label 'phase7-selftest.ps1/start'

$names = ($selected | ForEach-Object { $_.Name }) -join ', '
Write-Host "[phase7] running $($selected.Count) scenario(s), timeout ${TimeoutSec}s each: $names" -ForegroundColor Cyan

$results = @()
# Per-scenario coverage tag, filled by Get-CoverageAudit; printed in the coverage table.
$coverageTags = @{}
$dimensionTags = @{}   # must be declared BEFORE the loop (it was inside it: the table came out empty)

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
    $blog = Join-Path $env:TEMP ("banix-phase7-build-{0}-{1}.log" -f $s.Name, $LogTag)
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
    # run-gate.ps1 copies it with the glob 'p7-*.log', which still matches a tagged name.
    $slog = Join-Path $GateDir ("p7-{0}-{1}.log" -f $s.Name, $LogTag)
    if (Test-Path -LiteralPath $slog) { Remove-Item -LiteralPath $slog -Force }

    $expectArg = ($s.Expect -join ',')
    $tlog = Join-Path $env:TEMP ("banix-phase7-test-{0}-{1}.log" -f $s.Name, $LogTag)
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
    # Both audits are collected per scenario, INSIDE the loop. (This call was once placed
    # in the post-loop summary by mistake and silently produced an empty table -- hence the
    # completeness self-check after the loop.)
    $dimensionTags[$s.Name] = Get-DimensionAudit -Log $clean -Name $s.Name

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

Invoke-StaleQemuReap -Enabled:$ReapStaleQemu -StaleAgeSec $StaleAgeSec -Label 'phase7-selftest.ps1/end'

$failed = @($results | Where-Object { $_.State -eq 'FAIL' })
$passed = @($results | Where-Object { $_.State -eq 'PASS' })
$skipped = @($results | Where-Object { $_.State -eq 'SKIP' })

Write-Host ''
Write-Host '================ phase 7 acceptance summary ================' -ForegroundColor Cyan
foreach ($r in $results) {
    $tail = if ($r.Detail) { "  <- $($r.Detail)" } else { '' }
    $colour = switch ($r.State) { 'PASS' { 'Green' } 'SKIP' { 'Yellow' } default { 'Red' } }
    Write-Host ("  {0,-10} {1}{2}" -f $r.Name, $r.State, $tail) -ForegroundColor $colour
}
Write-Host ''
Write-Host '================ phase 7 coverage audit ================' -ForegroundColor Cyan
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
Write-Host ''
if ($dimensionTags.Count -ne $results.Count -or $coverageTags.Count -ne $results.Count) {
    Write-Host ("  !! HARNESS SELF-CHECK FAILED: audits collected dimension={0}/coverage={1} of {2} scenarios -- the tables below are INCOMPLETE (this is a script bug, not a kernel finding)" -f $dimensionTags.Count, $coverageTags.Count, $results.Count) -ForegroundColor Red
}
Write-Host '================ phase 7 dimension audit ================' -ForegroundColor Cyan
Write-Host ("  {0,-10} {1,-14} {2,-24} {3,-30} {4}" -f 'scenario', 'alignment', 'fixup', 'demand', 'fork-phys')
foreach ($r in $results) {
    $d = $null
    if ($dimensionTags.ContainsKey($r.Name)) { $d = $dimensionTags[$r.Name] }
    if (-not $d) { continue }
    Write-Host ("  {0,-10} {1,-14} {2,-24} {3,-30} {4}" -f $r.Name, $d['alignment'], $d['fixup'], $d['demand'], $d['fork-phys'])
}
Write-Host ''
Write-Host '  not-observable = the kernel printed no counter for that dimension, so this run says'
Write-Host '  NOTHING about it. That is a coverage gap to report, never a pass to assume.'
Write-Host '  ZERO = the evidence is there and the dimension is NOT covered by this run.'
Write-Host ("  serial logs: {0}" -f $GateDir)
Write-Host ''
if ($failed.Count -eq 0) {
    Write-Host ("phase 7 acceptance: {0} PASS, {1} SKIP, 0 FAIL" -f $passed.Count, $skipped.Count) -ForegroundColor Green
    exit 0
} else {
    Write-Host ("phase 7 acceptance: {0} FAIL, {1} PASS, {2} SKIP" -f $failed.Count, $passed.Count, $skipped.Count) -ForegroundColor Red
    exit 1
}
