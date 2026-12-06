#Requires -Version 5.1
<#
    Banix -- real-Linux-program-over-the-network acceptance (stage 9, layer 4 cap).

    This is the strongest statement the network work makes: a REAL Ubuntu program,
    loaded from the disk ext2 root and run against the Linux x86-64 ABI layer, uses
    glibc's own socket()/connect()/send()/recv()/poll() to talk to the emulated
    network.  The kernel is nowhere in the middle except as the thing that must
    implement those syscalls correctly.

    It boots with BOTH a disk (build\rootfs.img, holding /usr/bin/python3 and
    /etc/resolv.conf) AND a virtio NIC on QEMU user-mode networking, and requires
    the guest to prove, from its own serial log:

        * the python3 socket program starts and reads /etc/resolv.conf
        * DNS: socket.gethostbyname('example.com') resolves via 10.0.2.3
        * TCP: create_connection((ip,80)) completes and an HTTP GET gets a reply
        * the child process exits 0
        * "selftest linuxnet: PASS"

    Contrast with the neighbouring directed modes:
        net      -- kernel-side protocol stack (no userland at all)
        linuxfs  -- real userland against the ABI, but no network
    linuxnet is where the two meet.

    It is a DIRECTED mode (needs a NIC and a disk), so it is NOT part of
    `banix.selftest=all`; run it through this script.

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\linuxnet-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\linuxnet-selftest.ps1 -NoBuild

    Exit codes: 0 = PASS, 1 = FAIL, 2/4 = prerequisite/build error.

    Pure ASCII, no BOM.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'linuxnet',
    [string]$FsImg = 'build\rootfs.img',
    # Cold boot + python3 dynamic start + DNS + one TCP session; 240 s is the measured
    # head-room on the reference QEMU for the disk-backed python startup alone.
    [int]$TimeoutSec = 240,
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root   = Split-Path -Parent $PSScriptRoot
$Pyrun  = Join-Path $PSScriptRoot 'pyrun.ps1'
if (-not (Test-Path -LiteralPath $Pyrun)) { Write-Host "missing $Pyrun" -ForegroundColor Red; exit 2 }

# Whole-line tokens (see pyrun.ps1): 'exact' or 'prefix*'.
$Expect = @(
    '[linuxnet] begin*',
    'BANIX_DNS*',                       # python prints "BANIX_DNS <ip>"
    'BANIX_HTTP*',                      # python prints the reply's first bytes
    'BANIX_OK',
    '[linuxnet] spawn rc=0 setup_ok=1',
    'selftest linuxnet: PASS'
)

$argv = @(
    '-Tag', $Tag,
    '-FsImg', $FsImg,
    '-Net',
    '-Cmdline', 'banix.selftest=linuxnet',
    '-TimeoutSec', "$TimeoutSec",
    '-Expect', ($Expect -join ';')
)
if ($NoBuild) { $argv += '-NoBuild' }

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Pyrun @argv
exit $LASTEXITCODE
