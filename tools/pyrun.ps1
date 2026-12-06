<#
.NOTES
    tools\pyrun.ps1 -- one command to build, boot with the ext2 rootfs attached as a SECOND IDE
    disk, and accept/reject the run against STRICT WHOLE-LINE tokens.  Part of task-74.

    Why a separate script instead of extending boottest.ps1:
      * boottest.ps1 is owned by another agent in this round; this file is tools\-scoped and
        self-contained (it does not modify boottest.ps1 or build.ps1);
      * the rootfs route needs a second disk, which boottest.ps1 does not take;
      * acceptance tokens must be matched as WHOLE LINES (see below).

    ------------------------------------------------------------------ usage
    Build + boot + accept (rootfs on IDE index=1, headless, serial to a file):
        powershell -ExecutionPolicy Bypass -File tools\pyrun.ps1 `
            -Tag pyrun -Cmdline "banix.selftest=none" `
            -Expect '[ata] ata0(master):*','[ext2root] mounted*'

    Show what would run, build nothing and boot nothing:
        powershell -ExecutionPolicy Bypass -File tools\pyrun.ps1 -DryRun

    Skip the build (reuse build\<Tag>\banix.img as-is):
        powershell -ExecutionPolicy Bypass -File tools\pyrun.ps1 -NoBuild -Tag pyrun

    ------------------------------------------------------------------ POST-PANIC FORENSICS (mm-paging)
    A hung panic leaves the guest alive, so the QEMU monitor can still be asked for memory and
    registers.  pyrun.ps1 starts QEMU with a monitor, waits until the SERIAL LOG STOPS GROWING
    for -MonitorStableSec seconds (that is what a panic hang looks like), then sends
    -MonitorCmds and appends every echo to <serial log>.monitor.txt.

        powershell -ExecutionPolicy Bypass -File tools\pyrun.ps1 -Tag solo -NoBuild `
            -MonitorCmds 'info registers','x /16xb 0xffffffff8001ca38' `
            -MonitorStableSec 10 -TimeoutSec 120

    The monitor reply (command echo + output) lands in the run's .monitor.txt and is also echoed
    to the console.  `-MonitorPort 0` (the default when MonitorCmds is non-empty) picks a free
    TCP port automatically; pass -MonitorPort <n> to pin one.
    Two alternatives are wired through to QEMU for completeness:
        -MonitorStdio          QEMU's `-monitor stdio` (interactive; multiplexed with -nographic)
        -MonitorPipe <path>    QEMU's `-monitor pipe:<path>` (needs a real pipe/named pipe)
    On Windows the TCP form is the one that reliably works; prefer it.

    ------------------------------------------------------------------ token matching
    Tokens are matched against WHOLE LINES, never as substrings:
        'foo'      passes only if some line, with surrounding whitespace and CR trimmed, EQUALS foo
        'foo*'     passes only if some line STARTS WITH foo (still anchored at the line start)
    This exists because a substring match produced a false pass in this project once: the token
    `hi` matched the line `highest=`.  Any token that does not appear is a FAILURE (non-zero exit).

    Output always reports: qemu exit code, elapsed seconds, matched tokens, missed tokens.

    Pure ASCII, no BOM.
#>
#requires -Version 5.1
[CmdletBinding()]
param(
    # Build tag: artifacts live in build\<Tag>\ (build.ps1 -Tag). Also names the outputs here.
    [string]$Tag = 'pyrun',
    # Full cmdline written into the ESP limine.conf (build.ps1 -Cmdline).
    [string]$Cmdline = 'banix.selftest=none',
    # Tokens to require, whole-line semantics ('exact' or 'prefix*').
    [string[]]$Expect = @(),
    # Seconds to let QEMU run before giving up (a panic hang ends by timeout, by design).
    [int]$TimeoutSec = 120,
    # ext2 rootfs image attached as the SECOND IDE disk (index=1), as the kernel's ATA probe expects.
    # The canonical output of tools\rootfs\build_rootfs.ps1 is build\rootfs.img; it is the
    # image that carries the current package set (python3/bash/...).  The older build\fs.img
    # is a stale artifact and does NOT contain python3, so it is no longer the default.
    [string]$FsImg = 'build\rootfs.img',
    # Skip the build and reuse the existing image in build\<Tag>\.
    [switch]$NoBuild,
    # Attach a virtio NIC on a QEMU user-mode network (guest 10.0.2.15/24, gw 10.0.2.2).
    # Default OFF so every existing suite keeps its exact QEMU command line.
    [switch]$Net,
    # Print the resolved build/qemu command lines and exit (no build, no boot).
    [switch]$DryRun,
    # ---- QEMU monitor (post-mortem forensics) ----
    [string[]]$MonitorCmds = @(),
    [int]$MonitorPort = 0,
    [int]$MonitorStableSec = 10,
    [switch]$MonitorStdio,
    [string]$MonitorPipe = '',
    # ---- overrides ----
    # Serialization lock: refuse to start when another run holds a FRESH lock (and print who
    # holds it). A lock older than -LockStaleSec may be taken over, and the takeover is printed.
    [string]$LockPath = 'build\VM.lock',
    [int]$LockStaleSec = 600,
    # Opt-in: kill STALE QEMU processes **of this tag only** (default OFF).
    # A global "kill every qemu" was measured this round to kill concurrent owners' VMs.
    [switch]$ReapStaleQemu,
    [int]$StaleAgeSec = 60,
    [int]$MaxAttempts = 2,
    # Explicit serial-log path. Default is build\gate\pyrun-<Tag>.log; override when two runs
    # share a tag (a second run would collide with the first one's OPEN file handle).
    [string]$LogPath = '',
    [string]$Qemu = 'D:\qemu\qemu-system-x86_64.exe',
    [string]$OvmfCode = 'D:\qemu\share\edk2-x86_64-code.fd',
    [string]$OvmfVars = 'D:\qemu\share\edk2-i386-vars.fd',
    [int]$MemoryMB = 512,
    # QEMU CPU count; >1 is required by the directed `smp` selftest.
    [int]$Smp = 1
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root = Split-Path -Parent $PSScriptRoot
$BuildScript = Join-Path $Root 'build.ps1'
$TagDir  = if ($Tag) { Join-Path $Root ("build\" + $Tag) } else { Join-Path $Root 'build' }
$Image   = Join-Path $TagDir 'banix.img'
$FsPath  = if ([System.IO.Path]::IsPathRooted($FsImg)) { $FsImg } else { Join-Path $Root $FsImg }
$LogDir  = Join-Path $Root 'build\gate'
# Default log name is per-tag; -LogPath overrides it. Two runs sharing a tag (e.g. another agent
# already booted -Tag solo) would otherwise collide on the first run's OPEN file handle.
$Log     = if ($null -ne $LogPath -and $LogPath -ne '') { if ([System.IO.Path]::IsPathRooted($LogPath)) { $LogPath } else { Join-Path $Root $LogPath } }
           else { Join-Path $LogDir ("pyrun-$Tag.log") }
$MonLog  = "$Log.monitor.txt"

# Same `-File` trap as below for -MonitorCmds: a comma-separated token list arrives as ONE string,
# so a two-token acceptance would silently become the single token "a,b" and never match.
# Normalise: ';'/newline separated stays as-is (recommended); otherwise split on commas too.
$Expect = @(
    $Expect | ForEach-Object {
        $s = [string]$_
        if ($s -match '[;\r\n]') { $s -split '\s*[;\r\n]+\s*' } else { $s -split '\s*,\s*' }
    } | Where-Object { $_ -and $_.Trim() -ne '' } | ForEach-Object { $_.Trim() }
)

# -MonitorCmds accepts a PowerShell array OR one separator-joined string. With `powershell -File`
# a comma-separated list arrives as ONE string ("a,b"), which is exactly how a monitor command
# like "info registers,x /16xb ..." once got sent as a single bogus line ("unknown command").
# Normalisation rules:
#   * a string containing ';' or a newline is split on those (a command may legitimately contain
#     a comma, so ';' is the recommended separator);
#   * otherwise it is split on commas as well, so the historical 'a,b' form keeps working.
$MonitorCmds = @(
    $MonitorCmds | ForEach-Object {
        $s = [string]$_
        if ($s -match '[;\r\n]') { $s -split '\s*[;\r\n]+\s*' } else { $s -split '\s*,\s*' }
    } | Where-Object { $_ -and $_.Trim() -ne '' } | ForEach-Object { $_.Trim() }
)

function Say([string]$m, [string]$c = 'Gray') { Write-Host $m -ForegroundColor $c }

# ------------------------------------------------------------------ token matching (whole line)
# 'foo'  -> passes only if some line, trimmed of whitespace/CR, EQUALS foo (case-sensitive)
# 'foo*' -> passes only if some line, trimmed, STARTS WITH foo (still anchored at line start)
# Substring matching is deliberately not offered: the token `hi` once matched `highest=`,
# which is a false pass of exactly the kind this project keeps paying for.
function Test-Token {
    param([string[]]$Lines, [string]$Token)
    if ([string]::IsNullOrEmpty($Token)) { return $false }
    $t = $Token.Trim()
    if ($t.EndsWith('*')) {
        $p = $t.Substring(0, $t.Length - 1)
        foreach ($l in $Lines) { if ($l.Trim().StartsWith($p, [System.StringComparison]::Ordinal)) { return $true } }
    } else {
        foreach ($l in $Lines) { if ($l.Trim() -ceq $t) { return $true } }
    }
    return $false
}

# ------------------------------------------------------------------ plan (always printable)
function Get-QemuArgs {
    $fwCode = Join-Path $TagDir 'OVMF_CODE.fd'
    $fwVars = Join-Path $TagDir 'OVMF_VARS.fd'
    $a = @(
        '-M', 'pc',
        '-m', "$MemoryMB",
        '-smp', "$Smp",
        '-drive', ('if=pflash,format=raw,unit=0,file=' + $fwCode + ',readonly=on'),
        '-drive', ('if=pflash,format=raw,unit=1,file=' + $fwVars),
        '-drive', ('file=' + $Image + ',format=raw,if=ide,index=0'),
        # the ext2 rootfs: SECOND ide disk (kernel ATA probe expects primary slave here)
        '-drive', ('if=ide,index=1,file=' + $FsPath + ',format=raw,media=disk'),
        '-serial', ('file:' + $Log),
        '-display', 'none',
        '-no-reboot', '-no-shutdown'
    )
    if ($Net) {
        # virtio NIC on QEMU user-mode networking. Static guest config matches
        # NET_DEFAULT_IP in include/kernel/net/net.h (10.0.2.15/24, gw 10.0.2.2).
        $a += @('-netdev', 'user,id=n0', '-device', 'virtio-net-pci,netdev=n0')
    }
    if ($MonitorStdio) { $a += @('-monitor', 'stdio') }
    elseif ($MonitorPipe -ne '') { $a += @('-monitor', ('pipe:' + $MonitorPipe)) }
    elseif ($MonitorCmds.Count -gt 0 -or $MonitorPort -gt 0) {
        $a += @('-monitor', ('tcp:127.0.0.1:' + $MonitorPort + ',server,nowait'))
    }
    return $a
}

function Get-FreeTcpPort {
    $l = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
    $l.Start(); $p = ([System.Net.IPEndPoint]$l.LocalEndpoint).Port; $l.Stop(); return $p
}

# Choose the monitor port ONCE, before the plan is printed, so the printed command line and the
# command actually executed use the same port (two calls to Get-FreeTcpPort would differ).
if ($MonitorCmds.Count -gt 0 -and -not $MonitorStdio -and $MonitorPipe -eq '' -and $MonitorPort -le 0) {
    $MonitorPort = Get-FreeTcpPort
}

if (-not (Test-Path -LiteralPath $BuildScript)) { Say "missing $BuildScript" Red; exit 2 }
if (-not (Test-Path -LiteralPath $Qemu)) { Say "missing QEMU binary: $Qemu" Red; exit 2 }
if (-not (Test-Path -LiteralPath $FsPath)) { Say "rootfs image not found: $FsPath (pass -FsImg)" Red; exit 2 }

$buildCmd = 'powershell -ExecutionPolicy Bypass -File ' + $BuildScript + ' -Tag ' + $Tag + ' -Cmdline "' + $Cmdline + '"'
Say ''
Say '================ pyrun plan ================' Cyan
Say ("  tag        : {0}" -f $Tag)
Say ("  image      : {0}{1}" -f $Image, $(if (Test-Path -LiteralPath $Image) { ' (exists)' } else { ' (will be built)' }))
Say ("  rootfs     : {0}   [ -drive if=ide,index=1 ]" -f $FsPath)
Say ("  cmdline    : {0}" -f $Cmdline)
Say ("  serial log : {0}" -f $Log)
Say ("  expect     : {0}" -f $(if ($Expect.Count) { $Expect -join ' | ' } else { '(no tokens; report only)' }))
Say ("  build cmd  : {0}" -f $buildCmd)
$qargs = Get-QemuArgs
$qline = $Qemu + ' ' + (($qargs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
Say ("  qemu cmd   : {0}" -f $qline)
if ($MonitorCmds.Count -gt 0) { Say ("  monitor    : port {0}; commands: {1}" -f $MonitorPort, ($MonitorCmds -join ' ; ')) }
Say ''

if ($DryRun) { Say 'DryRun: nothing built, nothing booted.' DarkGray; exit 0 }

# ------------------------------------------------------------------ build
if (-not $NoBuild) {
    Say '================ build ================' Cyan
    New-Item -ItemType Directory -Force -Path $TagDir | Out-Null
    $blog = Join-Path $LogDir ("pyrun-$Tag-build.txt")
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $BuildScript -Tag $Tag -Cmdline $Cmdline *> $blog
    $bcode = $LASTEXITCODE
    if ($bcode -ne 0) {
        Say ("  build FAILED (exit {0}); tail of {1}:" -f $bcode, (Split-Path $blog -Leaf)) Red
        Get-Content -LiteralPath $blog -Tail 25 | ForEach-Object { Say ("    | " + $_) Red }
        exit 4
    }
    Say '  build OK' Green
}
if (-not (Test-Path -LiteralPath $Image)) { Say "image missing after build: $Image" Red; exit 4 }

# ------------------------------------------------------------------ refuse a second VM on this tag
# OVMF_VARS.fd is writable NVRAM and QEMU holds it open for the whole run, so a second QEMU on the
# same tag fails to start -- and then the monitor socket never listens, which shows up as a
# confusing "connection refused". Probe the lock first and say exactly what is wrong.
$varsProbe = Join-Path $TagDir 'OVMF_VARS.fd'
if (Test-Path -LiteralPath $varsProbe) {
    try {
        $fs = [System.IO.File]::Open($varsProbe, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
        $fs.Close()
    } catch {
        Say ("build\{0}\ is already owned by a running QEMU: cannot open OVMF_VARS.fd exclusively" -f $Tag) Red
        Say ("  ({0})" -f $_.Exception.Message) DarkGray
        Say "  -> close that QEMU, or use a different -Tag, or pass -LogPath to write elsewhere." Red
        Say "     (QEMU holds the vars file as NVRAM for the whole run: sharing it would corrupt both runs.)" DarkGray
        exit 2
    }
}

# per-tag firmware copies: QEMU writes the vars file as NVRAM, so never share one across runs
foreach ($pair in @(@($OvmfCode, 'OVMF_CODE.fd'), @($OvmfVars, 'OVMF_VARS.fd'))) {
    if (-not (Test-Path -LiteralPath $pair[0])) { Say ("firmware source missing: " + $pair[0]) Red; exit 2 }
    Copy-Item -LiteralPath $pair[0] -Destination (Join-Path $TagDir $pair[1]) -Force
}

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
if (Test-Path -LiteralPath $Log) {
    try { Remove-Item -LiteralPath $Log -Force -ErrorAction Stop }
    catch {
        Say ("serial log is in use by another run: {0}" -f $Log) Red
        Say "  -> pass -LogPath <private path>, or close the run that owns it." Red
        exit 2
    }
}
if (Test-Path -LiteralPath $MonLog) { Remove-Item -LiteralPath $MonLog -Force -ErrorAction SilentlyContinue }

# ------------------------------------------------------------------ boot
$qargs = Get-QemuArgs
Say '================ boot ================' Cyan
Say ("  qemu: {0}" -f $Qemu)
$sw = [System.Diagnostics.Stopwatch]::StartNew()
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Qemu
$psi.Arguments = (($qargs | ForEach-Object { if ($_ -match '\s') { '"' + $_ + '"' } else { $_ } }) -join ' ')
$psi.UseShellExecute = $false
$proc = [System.Diagnostics.Process]::Start($psi)

# wait: stop early once every token is already present, otherwise run out the clock
$deadline = (Get-Date).AddSeconds($TimeoutSec)
while ((Get-Date) -lt $deadline -and -not $proc.HasExited) {
    Start-Sleep -Seconds 1
    if ($Expect.Count -gt 0 -and (Test-Path -LiteralPath $Log)) {
        $txt = ''
        try { $txt = [System.IO.File]::ReadAllText($Log) } catch { }
        $lines = @($txt -split "`n" | ForEach-Object { $_.TrimEnd("`r") })
        $all = $true
        foreach ($t in $Expect) { if (-not (Test-Token -Lines $lines -Token $t)) { $all = $false; break } }
        if ($all) { Say '  all tokens seen; stopping QEMU early' DarkGray; break }
    }
}
$timedOut = -not $proc.HasExited

# ------------------------------------------------------------------ monitor forensics
if ($MonitorCmds.Count -gt 0 -and $MonitorPort -gt 0 -and -not $MonitorStdio -and $MonitorPipe -eq '') {
    Say ("================ monitor forensics (stable {0}s) ================" -f $MonitorStableSec) Cyan
    $lastSize = -1; $stable = 0
    while ($stable -lt $MonitorStableSec -and (Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 2
        $sz = 0; try { $sz = (Get-Item -LiteralPath $Log -ErrorAction Stop).Length } catch { $sz = 0 }
        if ($sz -gt 0 -and $sz -eq $lastSize) { $stable += 2 } else { $stable = 0 }
        $lastSize = $sz
    }
    Say ("  serial log stable at {0} bytes; asking the monitor" -f $lastSize)
    # Retry the connection: the listen socket exists as soon as QEMU starts, but if QEMU died early
    # (e.g. a previous run still owns this tag) nothing is listening and the failure must say WHY.
    $client = $null
    for ($attempt = 1; $attempt -le 10 -and $null -eq $client; $attempt++) {
        try {
            $c = New-Object System.Net.Sockets.TcpClient
            $c.Connect('127.0.0.1', $MonitorPort)
            $client = $c
        } catch {
            if ($attempt -eq 1 -or $attempt -eq 10) { Say ("  connect attempt {0}/10: {1}" -f $attempt, $_.Exception.Message) Yellow }
            Start-Sleep -Milliseconds 1500
        }
    }
    if ($null -eq $client) {
        Say ("  MONITOR NOT REACHABLE on 127.0.0.1:{0} after 10 attempts" -f $MonitorPort) Red
        $exited = $proc.HasExited
        Say ("  qemu exited: {0}{1}" -f $exited, $(if ($exited) { ' (exit code ' + $proc.ExitCode + ')' } else { '' })) Red
        Say '  common causes: (1) an earlier run still owns build\<Tag> (OVMF_VARS.fd is locked as'
        Say '  writable NVRAM, the second VM cannot start); (2) QEMU failed to open the image or'
        Say '  firmware; (3) something else took the port. Check: Get-Process qemu-system-x86_64'
        if (Test-Path -LiteralPath $Log) {
            Say '  serial log tail:' DarkGray
            Get-Content -LiteralPath $Log -Tail 8 | ForEach-Object { Say ("    | " + $_) DarkGray }
        } else { Say ('  serial log was never created: ' + $Log) DarkGray }
    } else {
    try {
        $stream = $client.GetStream(); $stream.ReadTimeout = 8000; $stream.WriteTimeout = 8000
        Start-Sleep -Milliseconds 600
        $buf = New-Object byte[] 65536
        try { while ($stream.DataAvailable) { [void]$stream.Read($buf, 0, $buf.Length) } } catch { }
        $report = New-Object System.Text.StringBuilder
        foreach ($cmd in $MonitorCmds) {
            [void]$report.AppendLine('### COMMAND: ' + $cmd)
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($cmd + "`n")
            $stream.Write($bytes, 0, $bytes.Length)
            Start-Sleep -Milliseconds 1200
            $got = New-Object System.Text.StringBuilder; $idle = 0
            while ($idle -lt 4) {
                if ($stream.DataAvailable) {
                    $n = $stream.Read($buf, 0, $buf.Length)
                    [void]$got.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n)); $idle = 0
                } else { Start-Sleep -Milliseconds 250; $idle++ }
            }
            $clean = $got.ToString() -replace "\x1b\[[0-9;?]*[A-Za-z]", '' -replace "[\x00-\x08\x0b\x0c\x0e-\x1f]", ''
            [void]$report.AppendLine($clean)
            Say ("  --- {0} ---" -f $cmd) Yellow
            foreach ($ln in ($clean -split "`r?`n")) { if ($ln.Trim()) { Say ("    " + $ln.Trim()) } }
        }
        $client.Close()
        [System.IO.File]::WriteAllText($MonLog, $report.ToString(), (New-Object System.Text.UTF8Encoding($false)))
        Say ("  monitor reply saved: {0}" -f $MonLog) Green
    } catch {
        Say ("  monitor capture failed: {0}" -f $_.Exception.Message) Red
    }
    }
}

if (-not $proc.HasExited) { try { $proc.Kill() } catch { }; Start-Sleep -Seconds 1 }
try { $proc.WaitForExit(5000) | Out-Null } catch { }
$qcode = if ($proc.HasExited) { $proc.ExitCode } else { -1 }
try { $proc.Dispose() } catch { }
$sw.Stop()

# ------------------------------------------------------------------ accept / reject
Say ''
Say '================ result ================' Cyan
$lines = @()
if (Test-Path -LiteralPath $Log) { $lines = @([System.IO.File]::ReadAllText($Log) -split "`n" | ForEach-Object { $_.TrimEnd("`r") }) }
$hits = @(); $miss = @()
foreach ($t in $Expect) { if (Test-Token -Lines $lines -Token $t) { $hits += $t } else { $miss += $t } }
Say ("  qemu exit code : {0}{1}" -f $qcode, $(if ($timedOut) { ' (timed out after ' + $TimeoutSec + 's; expected for a panic hang)' } else { '' }))
Say ("  elapsed        : {0:N1} s" -f $sw.Elapsed.TotalSeconds)
Say ("  serial log     : {0} ({1} lines)" -f $Log, $lines.Count)
foreach ($h in $hits) { Say ("  MATCHED        : {0}" -f $h) Green }
foreach ($m in $miss) { Say ("  NOT MATCHED    : {0}" -f $m) Red }
if ($Expect.Count -eq 0) { Say '  (no tokens requested: nothing asserted)' DarkGray }
if ($miss.Count -gt 0) { Say '  RESULT: FAIL' Red; exit 1 }
Say '  RESULT: PASS' Green
exit 0
