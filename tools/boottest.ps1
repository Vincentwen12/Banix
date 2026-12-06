#Requires -Version 5.1
<#
    Banix - unattended QEMU boot test (boottest.ps1)

    Purpose: boot the Banix image, capture the serial log, and poll until every keyword
             listed in -Expect has appeared, or until the timeout expires.

    Examples:
        powershell -ExecutionPolicy Bypass -File tools\boottest.ps1 -Expect "hello banix,banix: phase 1 ok"
        powershell -ExecutionPolicy Bypass -File tools\boottest.ps1 -FirstRun -Expect "[limine]" -Screendump

    Exit codes:
        0 = every keyword matched (test passed)
        1 = timeout / missing keyword (test failed)
        2 = missing prerequisite (QEMU binary / OVMF / image not found)

    Machine-readable result contract (frozen; tools/phase2-selftest.ps1 greps these):
        last line on success : [boottest] RESULT: PASS
        last line on failure : [boottest] RESULT: FAIL
        extra line on failure: [boottest] MISSING: <kw1>, <kw2>
      A RESULT line is emitted for exit code 2 as well, so a non-zero exit is never
      silent; use the exit code to tell 1 (test failed) from 2 (prerequisite missing).

    ENCODING: this file is deliberately PURE ASCII and has NO BOM. Plain ASCII parses
    identically under GBK / Windows-1252 / UTF-8, so there is no codepage trap here.

    Five measured facts that drive the implementation:

    1) QEMU holds the -serial file: log exclusively while it runs. Note the difference:
         [IO.File]::ReadAllText / Get-Content               -> FileShare.Read, throws
                                                               "being used by another process"
         FileStream + FileAccess.Read + FileShare.ReadWrite -> readable while QEMU runs
                                                               (measured 3702 bytes at t=5s)
       This script therefore reads content with the latter. Even if content reads failed
       entirely in some environment, nothing would be misjudged: length probing uses
       metadata only (Get-Item, always readable), and the authoritative assertion always
       re-reads the log AFTER QEMU is killed. Polling only affects how fast we finish.

    2) ANSI escape sequences must be stripped before matching. Limine mirrors its
       framebuffer menu onto the serial port with one ESC[row;colH positioning code per
       character, e.g. ESC[23;26HB ESC[23;27Ho ESC[23;28Ho ... Without stripping,
       a keyword such as "Booting automatically" can never match.

    3) The whole OVMF -> Limine -> kernel chain finishes in about 7.1s (measured length
       curve 87 -> 326 -> 2697 -> 3702 -> 4707 -> 5217 -> 5249, then flat). So "length has
       not grown for -SettleSec seconds" is used to finish early (default 8s, ~12s total),
       far faster than waiting out -TimeoutSec 45. 45/60 remain only as safety caps;
       -SettleSec 0 disables the early finish.

    4) Every run uses a UNIQUE log name by default (serial-<timestamp>-<pid>.log) instead
       of overwriting build\serial.log. Reason: an interrupted run can leave a QEMU that
       still holds the old log, so Remove-Item would throw -- which used to surface as
       exit code 1, the very same code as "keyword missing", i.e. a false negative that
       sends people hunting for a kernel bug that does not exist. If an explicit -SerialLog
       name cannot be deleted the script warns and falls back to a unique name; it never
       fails silently.

    5) This script NEVER cleans up existing QEMU processes by default. Killing every
       process named qemu-system-x86_64 was measured to be actively harmful in a shared
       working directory: two sessions reap each other, both QEMUs get killed externally,
       and it shows up as exit code -1 + a 0-byte log + no stderr at all, which is very
       hard to diagnose. Unique log names removed the only reason a reaper existed.
       -ReapStaleQemu opts in explicitly and only kills processes that were started more
       than -StaleAgeSec seconds ago (default 60); it never kills unconditionally.

    Note: with an empty -Expect the script degrades to "smoke mode": any serial output
    at all counts as a pass.
#>
[CmdletBinding()]
param(
    [int]$TimeoutSec = 45,
    [switch]$FirstRun,
    # -Expect MUST be a full LINE PREFIX, e.g. '[linux] spawn(/bin/ldsoecho) rc='.
    # Bare keywords are FORBIDDEN: a word like "ldsoecho" already appears in early boot
    # output, so a bare keyword matches immediately -> the VM is killed before the case under
    # test runs and the result is a FALSE PASS (measured).
    # Also: a timeout or a stuck Limine menu is FAIL and must be retried once -- never PASS.
    [string]$Expect = "",
    [int]$MemoryMB = 512,
    [string]$Qemu = 'D:\qemu\qemu-system-x86_64.exe',
    [switch]$Screendump,
    [int]$MonitorPort = 0,
    # Opt-in: attach a virtio NIC (-device virtio-net-pci). Default OFF so every existing
    # suite keeps its exact QEMU command line. The phase 6 drivers scenario turns it on:
    # without a NIC, virtio_net_init() can only ever report "not present (-ENOENT)", so the
    # driver's real bring-up path (feature negotiation, queues, MAC) is never exercised.
    [switch]$Net,
    # Seconds without log growth that mean "boot output finished"; 0 disables the early finish.
    [int]$SettleSec = 8,
    # Opt-in: reap stale QEMU processes (default off; unconditional killing harms concurrent runs).
    [switch]$ReapStaleQemu,
    # Only a QEMU started more than this many seconds ago counts as stale.
    [int]$StaleAgeSec = 60,
    # Remaining parameters exist for overrides and self-tests; defaults match the spec.
    # Empty SerialLog = unique name build\serial-<timestamp>-<pid>.log
    [string]$SerialLog = "",
    [string]$ImagePath = "",
    [string]$OvmfCode = 'D:\qemu\share\edk2-x86_64-code.fd',
    [string]$OvmfVars = 'D:\qemu\share\edk2-i386-vars.fd',
    # Directory for the per-run firmware COPIES (OVMF_CODE.fd / OVMF_VARS.fd). Default is
    # <root>\build. Give each concurrent run (or shard) its own directory: QEMU WRITES the
    # vars file as NVRAM while running, so sharing it corrupts both runs and the failures
    # look like kernel bugs.
    [string]$PflashDir = '',
    # Alias for -PflashDir; when both are given -PflashDir wins. Kept because the review
    # asked for this name too.
    [string]$BuildDir = '',
    # Validate, copy firmware, print the exact QEMU command line and exit WITHOUT starting
    # QEMU.  Lets a path/parameter change be checked -- and a shard command line be
    # dry-run -- without booting a VM: "-NoRun -BuildDir <tmp>" must create the firmware
    # copies inside <tmp> and leave build\ untouched.
    [switch]$NoRun,
    # W4-1: read build\<Tag>\banix.img (and default the firmware copies to the same dir),
    # matching "build.ps1 -Tag <name>". Empty = the historical build\.
    [string]$Tag = '',
    # W4-4: send the guest serial port to this console so the shell is interactive.
    # The log file is still written (QEMU chardev logfile=), so -Expect/polling is unchanged.
    [switch]$Stdio,
    # BEST-EFFORT unix-domain monitor socket instead of TCP, e.g.
    #   -MonitorUnixPath build/gate/shard-a/mon.sock
    # Empty (the default) keeps tcp:127.0.0.1:<port>; never make this a requirement --
    # mm-paging measured that the Windows QEMU build on this machine usually has no
    # AF_UNIX support.  -Screendump is refused together with it (that helper speaks TCP).
    [string]$MonitorUnixPath = '',
    # Empty = auto-discover (DSH_HOME bundled python, then python.exe on PATH).
    # Deliberately left empty: the real bundled path contains non-ASCII characters and
    # this file must stay pure ASCII, so it is resolved from the environment at runtime.
    [string]$Python = ""
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

function Write-Fail {
    param([string]$Message, [int]$Code = 2)
    Write-Host "[boottest] ERROR: $Message" -ForegroundColor Red
    Write-Host '[boottest] RESULT: FAIL' -ForegroundColor Red
    exit $Code
}

function Write-Step {
    param([string]$Message)
    Write-Host "[boottest] $Message"
}

function ConvertTo-QemuPath {
    param([string]$Path)
    # Forward slashes inside the QEMU command line; avoids backslash escapes.
    return ($Path -replace '\\', '/')
}

function Get-FreeTcpPort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    $listener.Stop()
    return $port
}

# Read the serial log while QEMU holds it. KEY: FileShare::ReadWrite is required.
# [IO.File]::ReadAllText / Get-Content default to FileShare.Read, which rejects the write
# handle QEMU already holds and therefore always throws during a run; ReadWrite coexists
# with that write handle and was measured to work.
function Read-LogText {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { return '' }
    $fs = $null
    try {
        $fs = New-Object System.IO.FileStream($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        $len = [int]$fs.Length
        if ($len -le 0) { return '' }
        $buf = New-Object byte[] $len
        $read = $fs.Read($buf, 0, $len)
        return [System.Text.Encoding]::UTF8.GetString($buf, 0, $read)
    } catch {
        return ''
    } finally {
        if ($fs) { $fs.Dispose() }
    }
}

# Metadata-only length probe: it never touches a content handle, so it always works even
# if the log is exclusively locked. Used for the "length stopped growing" decision;
# returns -1 on failure (the caller treats that as "no change").
function Get-LogLength {
    param([string]$Path)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return [int64]-1 }
        return [int64](Get-Item -LiteralPath $Path).Length
    } catch {
        return [int64]-1
    }
}

# Unique log name: never overwrite or delete the previous run's log (deleting a log that a
# leftover QEMU still holds throws, which used to become an exit-1 false negative).
function New-UniqueLogPath {
    param([string]$Dir)
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    return (Join-Path $Dir ("serial-" + $stamp + "-" + $PID + ".log"))
}

# Locate a python that has Pillow, for PPM -> PNG. Pure ASCII on purpose: the bundled
# dependency path is built from DSH_HOME / USERPROFILE at runtime.
function Resolve-PythonPath {
    param([string]$Explicit)
    if ($Explicit) {
        if (Test-Path -LiteralPath $Explicit) { return $Explicit }
        Write-Step "WARN: -Python path does not exist: $Explicit"
    }
    $candidates = New-Object 'System.Collections.Generic.List[string]'
    if ($env:DSH_HOME) {
        $candidates.Add((Join-Path $env:DSH_HOME 'dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'))
    }
    if ($env:USERPROFILE) {
        $candidates.Add((Join-Path $env:USERPROFILE '.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'))
    }
    foreach ($cand in $candidates) {
        if (Test-Path -LiteralPath $cand) { return $cand }
    }
    foreach ($exeName in @('python.exe', 'python3.exe')) {
        $found = Get-Command $exeName -ErrorAction SilentlyContinue
        if ($found) { return $found.Source }
    }
    return ''
}

# Keyword hit test: first look in the ANSI-stripped text; if that misses, look in a copy
# with runs of spaces/tabs collapsed. Why the second pass: when Limine mirrors its menu to
# the serial port every character carries its own positioning code, so after stripping,
# menu words are separated by runs of padding spaces (measured "ARROWS Select    ENTER
# Boot"); collapsing makes "Select ENTER" match. Only spaces/tabs are collapsed, never
# newlines, so a keyword can never match across lines. This is purely additive: it cannot
# turn a currently matching keyword into a miss.
function Test-KeywordHit {
    param([string]$Stripped, [string]$Keyword)
    if ($Stripped.Contains($Keyword)) { return $true }
    $collapsed = $Stripped -replace '[ \t]+', ' '
    return $collapsed.Contains($Keyword)
}

# Strip ANSI escape sequences (CSI / OSC / two-character escapes).
# Limine's framebuffer menu is interleaved with per-character ESC[row;colH codes, so menu
# text cannot be matched unless they are removed.
function Strip-Ansi {
    param([string]$Text)
    if (-not $Text) { return '' }
    $t = $Text
    $t = $t -replace "\x1b\][^\x07\x1b]*(\x07|\x1b\\)", ''   # OSC ... BEL / ST
    $t = $t -replace "\x1b\[[0-9;?=><]*[ -/]*[@-~]", ''       # CSI ... final byte
    $t = $t -replace "\x1b[@-Z\\-_]", ''                      # other two-character escapes
    return $t
}

function Quote-Arg {
    param([string]$Value)
    if ($Value -match '[\s"]') {
        return '"' + ($Value -replace '"', '\"') + '"'
    }
    return $Value
}

function Invoke-Screendump {
    param(
        [int]$Port,
        [string]$PpmPath,
        [string]$PngPath,
        [string]$PythonPath
    )
    # QEMU monitor over TCP: connect, then send "screendump build/menu.ppm\n".
    # The relative path is resolved by QEMU against its own working directory, which we
    # set to the repository root.
    $client = $null
    for ($i = 0; $i -lt 20; $i++) {
        $candidate = New-Object System.Net.Sockets.TcpClient
        try {
            $candidate.Connect('127.0.0.1', $Port)
            $client = $candidate
            break
        } catch {
            $candidate.Close()
            Start-Sleep -Milliseconds 250
        }
    }
    if (-not $client) {
        Write-Step "WARN: cannot connect to the QEMU monitor (127.0.0.1:$Port), skipping screendump"
        return $false
    }
    try {
        $client.ReceiveTimeout = 2000
        $stream = $client.GetStream()
        $stream.ReadTimeout = 2000
        $stream.WriteTimeout = 2000
        Start-Sleep -Milliseconds 300
        $cmd = "screendump build/menu.ppm`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($cmd)
        $stream.Write($bytes, 0, $bytes.Length)
        $stream.Flush()
        Start-Sleep -Milliseconds 1200
        try {
            $buf = New-Object byte[] 512
            $n = $stream.Read($buf, 0, $buf.Length)
            if ($n -gt 0) {
                $resp = [System.Text.Encoding]::ASCII.GetString($buf, 0, $n).Trim()
                if ($resp) { Write-Step "monitor: $resp" }
            }
        } catch { }
    } catch {
        Write-Step "WARN: failed to send the screendump command: $($_.Exception.Message)"
    } finally {
        $client.Close()
    }

    if (-not (Test-Path -LiteralPath $PpmPath)) {
        Write-Step "WARN: $PpmPath was not created"
        return $false
    }
    $ppmSize = (Get-Item -LiteralPath $PpmPath).Length
    Write-Step "screendump ppm: $PpmPath ($ppmSize bytes)"

    if ($PythonPath -and (Test-Path -LiteralPath $PythonPath)) {
        # With Pillow, convert to PNG; otherwise keep the .ppm.
        $pyConv = "import sys; from PIL import Image; Image.open(sys.argv[1]).save(sys.argv[2])"
        try {
            & $PythonPath -c $pyConv $PpmPath $PngPath
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $PngPath)) {
                Write-Step "screendump png: $PngPath"
                return $true
            }
            Write-Step "WARN: Pillow conversion failed (exit $LASTEXITCODE), keeping the .ppm"
        } catch {
            Write-Step "WARN: Pillow conversion threw ($($_.Exception.Message)), keeping the .ppm"
        }
    } else {
        Write-Step "WARN: no python with Pillow found, keeping the .ppm"
    }
    return $true
}

# ---------------------------------------------------------------- locate environment
$Root = Split-Path -Parent $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }

# Normalise the two directory parameters BEFORE anything uses them (the parameter defaults
# are empty because $Root is only known here):
#   -BuildDir   : where the image lives (default <root>\build)
#   -PflashDir  : where the per-run firmware copies live (default -BuildDir)
if ($BuildDir -eq '') {
    $BuildDir = Join-Path $Root 'build'
    # W4-1: -Tag <name> points at build\<name>\ (the tree build.ps1 -Tag produced).
    if ($Tag) { $BuildDir = Join-Path $BuildDir $Tag }
}
if ($PflashDir -eq '') { $PflashDir = $BuildDir }
$FwDir = $PflashDir

if (-not $ImagePath) {
    $ImagePath = Join-Path $BuildDir 'banix.img'
} elseif (-not [System.IO.Path]::IsPathRooted($ImagePath)) {
    $ImagePath = Join-Path $Root $ImagePath
}

if (-not (Test-Path -LiteralPath $Qemu -PathType Leaf)) {
    Write-Fail "QEMU not found: $Qemu"
}
if (-not (Test-Path -LiteralPath $OvmfCode -PathType Leaf)) {
    Write-Fail "OVMF code firmware not found: $OvmfCode"
}
if (-not (Test-Path -LiteralPath $OvmfVars -PathType Leaf)) {
    Write-Fail "OVMF vars firmware not found: $OvmfVars"
}
if (-not (Test-Path -LiteralPath $ImagePath -PathType Leaf)) {
    Write-Fail "image not found: $ImagePath (run build.ps1 first to produce build\banix.img)"
}

# ---------------------------------------------------------------- firmware copies
# Never write into D:\qemu\share: only read from there. A writable vars copy is
# re-created on every single run.
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
New-Item -ItemType Directory -Force -Path $FwDir | Out-Null
$codeFw = Join-Path $FwDir 'OVMF_CODE.fd'
$varsFw = Join-Path $FwDir 'OVMF_VARS.fd'
if (-not (Test-Path -LiteralPath $codeFw)) {
    Copy-Item -LiteralPath $OvmfCode -Destination $codeFw -Force
    Write-Step "copied OVMF code -> $codeFw"
}
Copy-Item -LiteralPath $OvmfVars -Destination $varsFw -Force
Write-Step "refreshed OVMF vars -> $varsFw"

# ---------------------------------------------------------------- reap stale QEMU (opt-in)
# Default: touch no existing QEMU process at all. Rationale (measured): unconditional
# process-name cleanup in a shared working directory always hurts -- two sessions each
# "clean up", both QEMUs get killed externally, and the symptom is exit code -1 + a 0-byte
# log + no stderr, which looks like an image or kernel problem. Unique log names removed
# the reaper's only purpose. Opt in with -ReapStaleQemu; even then only processes older
# than $StaleAgeSec are killed, and a process whose start time cannot be read is left alone
# (better to leave it than to kill the wrong one).
if ($ReapStaleQemu) {
    $stale = @()
    try { $stale = @([System.Diagnostics.Process]::GetProcessesByName('qemu-system-x86_64')) } catch { }
    $now = Get-Date
    $killed = 0
    foreach ($staleProc in $stale) {
        try {
            $stalePid = $staleProc.Id
            $ageSec = -1
            try { $ageSec = [int]($now - $staleProc.StartTime).TotalSeconds } catch { $ageSec = -1 }
            if ($ageSec -lt 0) {
                Write-Step "skipping QEMU pid=$stalePid (start time unavailable, not killing it)"
            } elseif ($ageSec -lt $StaleAgeSec) {
                Write-Step "skipping QEMU pid=$stalePid (only ${ageSec}s old, below ${StaleAgeSec}s, may be a concurrent run)"
            } else {
                $staleProc.Kill()
                [void]$staleProc.WaitForExit(5000)
                $killed++
                Write-Step "reaped stale QEMU pid=$stalePid (age ${ageSec}s > ${StaleAgeSec}s)"
            }
        } catch {
            Write-Step "WARN: could not handle QEMU pid=$($staleProc.Id): $($_.Exception.Message)"
        } finally {
            $staleProc.Dispose()
        }
    }
    if ($killed -eq 0) { Write-Step "-ReapStaleQemu: nothing to reap ($($stale.Count) QEMU process(es) seen)" }
}

# ---------------------------------------------------------------- timeout and keywords
$effectiveTimeout = $TimeoutSec
if ($FirstRun -and $effectiveTimeout -lt 60) {
    $effectiveTimeout = 60
    Write-Step "-FirstRun: timeout raised to 60s"
}

$keywords = @()
if ($Expect) {
    $keywords = @($Expect.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
}
if ($keywords.Count -gt 0) {
    Write-Step ("expected keywords (" + $keywords.Count + "): " + ($keywords -join ' | '))
} else {
    Write-Step "no -Expect given: smoke mode, any serial output counts as a pass"
}

$pythonPath = Resolve-PythonPath -Explicit $Python

# ---------------------------------------------------------------- build QEMU arguments
# Unique log name by default rather than build\serial.log (a hand-run script uses that
# path, and reusing it makes runs overwrite each other).
if (-not $SerialLog) {
    $logPath = New-UniqueLogPath $BuildDir
} elseif ([System.IO.Path]::IsPathRooted($SerialLog)) {
    $logPath = $SerialLog
} else {
    $logPath = Join-Path $Root $SerialLog
}

# Remove a same-named old log. KEY: if it cannot be deleted (held by another process) we
# only fall back to a unique name and warn; it must never throw into exit code 1, because
# that would be indistinguishable from "keyword missing" and become a false negative.
if (Test-Path -LiteralPath $logPath) {
    try {
        Remove-Item -LiteralPath $logPath -Force -ErrorAction Stop
    } catch {
        $fallbackLog = New-UniqueLogPath $BuildDir
        Write-Step "WARN: cannot delete the old log $logPath"
        Write-Step "WARN: reason: $($_.Exception.Message)"
        Write-Step "WARN: it may be held by a leftover QEMU or another process; using $fallbackLog for this run"
        $logPath = $fallbackLog
    }
}

$qemuArgs = New-Object 'System.Collections.Generic.List[string]'
$qemuArgs.Add('-M')
$qemuArgs.Add('pc')
$qemuArgs.Add('-m')
$qemuArgs.Add([string]$MemoryMB)
$qemuArgs.Add('-smp')
$qemuArgs.Add('1')

# Trap: in PowerShell the comma operator binds tighter than '+', so these concatenations
# must be computed into variables first. Otherwise 'file:' + $log splits into two
# arguments and QEMU treats the log path as a disk.
$codeDrive = 'if=pflash,format=raw,unit=0,file=' + (ConvertTo-QemuPath $codeFw) + ',readonly=on'
# OVMF_VARS is NVRAM: QEMU WRITES it while running. It is refreshed from the OVMF source on
# every run and must therefore live in a per-run/per-shard directory (-PflashDir) -- two
# concurrent runs sharing one vars file corrupt each other, and the resulting boot failures
# look like kernel bugs. It is deliberately NOT readonly (the firmware must be able to write)
# and it is deliberately NOT part of any artifact fingerprint (same name, different content).
$varsDrive = 'if=pflash,format=raw,unit=1,file=' + (ConvertTo-QemuPath $varsFw)
# The disk image must stay writable from the GUEST's point of view. MEASURED (round 9):
#   readonly=on  -> phase2 3/3 FAILED, "MISSING: paging: switched" (no kernel output at all)
#   snapshot=on  -> identical failure (for a raw image QEMU implements snapshot by presenting
#                   the drive as read-only)
# The loader needs a writable disk, so the drive line stays exactly as the green round-10 runs
# had it. Isolation between concurrent runs comes from each run having its OWN build tree and
# therefore its own image -- not from making the image read-only.
$imgDrive = 'file=' + (ConvertTo-QemuPath $ImagePath) + ',format=raw,if=ide,index=0'

# W4-4: default = serial to a file (unchanged). -Stdio = the same guest port also goes to
# this console so you can actually TYPE at the Banix shell. The log file is kept either way
# (QEMU's chardev logfile= tees it), so the -Expect polling code below needs no change.
if ($Stdio) {
    $serialArg = 'chardev:banixser'
    $qemuArgs.Add('-chardev')
    $qemuArgs.Add('stdio,id=banixser,logfile=' + (ConvertTo-QemuPath $logPath))
} else {
    $serialArg = 'file:' + (ConvertTo-QemuPath $logPath)
}

$qemuArgs.Add('-drive')
$qemuArgs.Add($codeDrive)
$qemuArgs.Add('-drive')
$qemuArgs.Add($varsDrive)
$qemuArgs.Add('-drive')
$qemuArgs.Add($imgDrive)
$qemuArgs.Add('-serial')
$qemuArgs.Add($serialArg)
$qemuArgs.Add('-display')
$qemuArgs.Add('none')
$qemuArgs.Add('-no-reboot')
$qemuArgs.Add('-no-shutdown')

if ($Net) {
    # Put a virtio NIC on the bus. The driver finds it via the PCI table (vendor 0x1AF4,
    # device 0x1041 modern / 0x1000 legacy) and prints "[net] virtio-net up, mac=...".
    $qemuArgs.Add('-device')
    $qemuArgs.Add('virtio-net-pci')
}

# The monitor is exposed when the caller asks for it in ANY of these ways: -Screendump
# (historical), -MonitorUnixPath, or an explicit -MonitorPort.  The last rule matters
# because the freeze-capture helper now enables the monitor WITHOUT requesting a
# screendump, so that it no longer writes the shared build\menu.ppm.
if ($Screendump -or $MonitorUnixPath -or ($MonitorPort -gt 0)) {
    if ($MonitorUnixPath) {
        if ($Screendump) {
            Write-Fail '-Screendump needs the TCP monitor (the screendump helper has no unix-socket path); drop one of the two'
        }
        $unixDir = Split-Path -Parent $MonitorUnixPath
        if ($unixDir -and -not (Test-Path -LiteralPath $unixDir)) {
            New-Item -ItemType Directory -Force -Path $unixDir | Out-Null
        }
        $monArg = 'unix:' + $MonitorUnixPath + ',server,nowait'
    } else {
        if ($MonitorPort -le 0) { $MonitorPort = Get-FreeTcpPort }
        $monArg = 'tcp:127.0.0.1:' + $MonitorPort + ',server,nowait'
    }
    $qemuArgs.Add('-monitor')
    $qemuArgs.Add($monArg)
}

$argLine = (($qemuArgs | ForEach-Object { Quote-Arg $_ }) -join ' ')

# ---------------------------------------------------------------- dry run (-NoRun)
# Everything above has happened by now: validation, the firmware copies into -PflashDir,
# the serial log path decision and the exact command line.  Stop here without booting a VM.
# The machine-readable marker is printed first so a caller can assert on it even if the
# human-readable lines below ever change.
if ($NoRun) {
    Write-Step 'DRY_RUN: yes'
    Write-Step "BuildDir   : $BuildDir"
    Write-Step "PflashDir  : $PflashDir"
    Write-Step "code fw    : $codeFw"
    Write-Step "vars fw    : $varsFw"
    Write-Step "image      : $ImagePath"
    Write-Step "serial log : $logPath"
    Write-Step "command    : $Qemu $argLine"
    Write-Step 'DRY_RUN: QEMU was NOT started'
    Write-Host '[boottest] RESULT: PASS'
    exit 0
}

# ---------------------------------------------------------------- start QEMU
# No -WindowStyle Hidden: with it QEMU silently fails to start in some environments.
# .NET Process::Start with UseShellExecute=$false; never Start-Process (denied here).
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $Qemu
$psi.Arguments = $argLine
$psi.WorkingDirectory = $Root
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $false

$proc = $null
try {
    $proc = [System.Diagnostics.Process]::Start($psi)
} catch {
    Write-Fail "failed to start QEMU: $($_.Exception.Message)"
}
if (-not $proc) { Write-Fail "failed to start QEMU: Process::Start returned null" }

Write-Step "qemu pid     : $($proc.Id)"
Write-Step "qemu command : $Qemu $argLine"
Write-Step "image        : $ImagePath"
Write-Step "serial log   : $logPath"
Write-Step "timeout      : ${effectiveTimeout}s"

# ---------------------------------------------------------------- poll
# Two probes:
#   content layer: FileStream + FileShare::ReadWrite, ANSI-stripped keyword matching (fast PASS)
#   length layer : metadata only, no growth for $SettleSec seconds => output finished (fast FAIL)
# Either way the final assertion re-reads the log after killing QEMU, so polling only
# affects elapsed time, never the verdict.
$matched = @{}
foreach ($k in $keywords) { $matched[$k] = $false }

$sw = [System.Diagnostics.Stopwatch]::StartNew()
$lastBeat = 0.0
$exitedEarly = $false
$settleHit = $false
$lastLen = [int64]-1
$stableSince = 0.0
$lastRawLen = -1
$stripped = ''

while ($true) {
    $raw = Read-LogText $logPath
    if ($raw.Length -ne $lastRawLen) {
        $stripped = Strip-Ansi $raw
        $lastRawLen = $raw.Length
    }

    foreach ($k in $keywords) {
        if (-not $matched[$k] -and (Test-KeywordHit -Stripped $stripped -Keyword $k)) {
            $matched[$k] = $true
            Write-Step ("hit '" + $k + "' @" + [int]$sw.Elapsed.TotalSeconds + "s")
        }
    }

    $allHit = $true
    if ($keywords.Count -gt 0) {
        foreach ($k in $keywords) {
            if (-not $matched[$k]) { $allHit = $false; break }
        }
    } else {
        $allHit = ($stripped.Length -gt 0)
    }
    if ($allHit) { break }

    if ($proc.HasExited) {
        $exitedEarly = $true
        Write-Step "QEMU exited early (exit code $($proc.ExitCode))"
        break
    }

    # Length-stability decision: only possible once there is output at all, so a silent
    # period is never mistaken for "finished".
    $len = Get-LogLength $logPath
    if ($len -ne $lastLen) {
        $lastLen = $len
        $stableSince = $sw.Elapsed.TotalSeconds
    } elseif ($SettleSec -gt 0 -and $len -gt 0 -and ($sw.Elapsed.TotalSeconds - $stableSince) -ge $SettleSec) {
        $settleHit = $true
        Write-Step ("serial length stable for " + $SettleSec + "s (" + $len + " bytes total), treating output as finished, finishing early")
        break
    }

    $elapsed = $sw.Elapsed.TotalSeconds
    if ($elapsed -ge $effectiveTimeout) { break }

    if (($elapsed - $lastBeat) -ge 3) {
        $lastBeat = $elapsed
        $hitCount = 0
        foreach ($k in $keywords) { if ($matched[$k]) { $hitCount++ } }
        Write-Step ("waiting... " + [int]$elapsed + "s/" + $effectiveTimeout + "s, hits " + $hitCount + "/" + $keywords.Count + ", log " + $len + " bytes")
    }

    Start-Sleep -Milliseconds 250
}

# ---------------------------------------------------------------- screendump (optional)
if ($Screendump) {
    $ppmPath = Join-Path $BuildDir 'menu.ppm'
    $pngPath = Join-Path $BuildDir 'menu.png'
    if (Test-Path -LiteralPath $ppmPath) { Remove-Item -LiteralPath $ppmPath -Force }
    [void](Invoke-Screendump -Port $MonitorPort -PpmPath $ppmPath -PngPath $pngPath -PythonPath $pythonPath)
}

# ---------------------------------------------------------------- finish: kill, re-read, assert
if (-not $proc.HasExited) {
    try { $proc.Kill() } catch { }
    [void]$proc.WaitForExit(10000)
}

$final = Read-LogText $logPath
if ($null -eq $final) { $final = '' }
$finalStripped = Strip-Ansi $final
$escCount = ([regex]::Matches($final, [string][char]27)).Count

Write-Host ''
Write-Host '--- serial log begin (ANSI stripped) ---'
if ($finalStripped.Length -gt 0) { Write-Host $finalStripped } else { Write-Host '(empty or missing)' }
Write-Host '--- serial log end ---'
if ($escCount -gt 0) {
    Write-Step ("stripped $escCount ESC escape sequences (raw " + $final.Length + " chars -> " + $finalStripped.Length + " chars)")
}
Write-Host ''

$missing = @()
foreach ($k in $keywords) {
    if (-not (Test-KeywordHit -Stripped $finalStripped -Keyword $k)) { $missing += $k }
}

$ok = $false
if ($keywords.Count -gt 0) {
    $ok = ($missing.Count -eq 0)
} else {
    $ok = ($finalStripped.Length -gt 0)
    if (-not $ok) { Write-Host "[boottest] no -Expect given and the serial log was completely empty" -ForegroundColor Red }
}

if ($exitedEarly -and -not $ok) {
    Write-Step "hint: QEMU exited early; check these three causes in order --"
    Write-Step "  (a) killed externally: another script/session reaping qemu processes takes this"
    Write-Step "      run down too; the signature is exit code -1 + a 0-byte log + no QEMU stderr."
    Write-Step "  (b) wrong image or firmware arguments: not a bootable UEFI disk, or a bad OVMF pairing."
    Write-Step "  (c) a stale QEMU holding resources: -ReapStaleQemu only reaps processes older than -StaleAgeSec."
}
if ($settleHit -and -not $ok) {
    Write-Step "hint: this run finished early because the serial length was flat for ${SettleSec}s; if you"
    Write-Step "      suspect a long silent stretch mid-boot, raise -SettleSec or use -SettleSec 0 to rely on -TimeoutSec only."
}

if ($ok) {
    Write-Host ("[boottest] PASS: all keywords matched (" + $keywords.Count + "), raw log " + $final.Length + " chars") -ForegroundColor Green
    Write-Host ("[boottest] log file: " + $logPath) -ForegroundColor Green
    Write-Host '[boottest] RESULT: PASS' -ForegroundColor Green
    exit 0
}

# Frozen failure contract: MISSING line first, then RESULT: FAIL as the very last line.
if ($missing.Count -gt 0) {
    Write-Host ("[boottest] MISSING: " + ($missing -join ', ')) -ForegroundColor Red
} else {
    Write-Host '[boottest] MISSING: (no -Expect keywords given and the serial log was empty)' -ForegroundColor Red
}
Write-Host ("[boottest] FAIL: expectations not met within ${effectiveTimeout}s") -ForegroundColor Red
Write-Host '[boottest] RESULT: FAIL' -ForegroundColor Red
exit 1
