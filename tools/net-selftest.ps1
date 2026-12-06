#Requires -Version 5.1
<#
    Banix -- network stack acceptance (stage 9).

    Boots with a virtio NIC on QEMU user-mode networking and requires the guest to
    prove, from its own serial log, that real Ethernet frames left the NIC AND the
    emulated peer answered:

        * link up + static config 10.0.2.15/24 gw 10.0.2.2
        * ARP resolve of the gateway, then ICMP echo to 10.0.2.2 with a reply
        * ARP resolve of 10.0.2.3, then ICMP echo to 10.0.2.3 with a reply
        * non-zero tx and rx frame counters
        * "selftest net: PASS"

    This is deliberately a DIRECTED mode (needs a NIC attached), so it is NOT part of
    `banix.selftest=all`; run it through this script.

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\net-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\net-selftest.ps1 -FsImg build\rootfs.img

    Exit codes: 0 = PASS, 1 = FAIL, 2 = prerequisite error.

    Pure ASCII, no BOM.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'netself',
    [string]$FsImg = 'build\rootfs.img',
    # The ICMP reply path is quick; 90 s covers a cold OVMF boot plus two pings.
    [int]$TimeoutSec = 90
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root  = Split-Path -Parent $PSScriptRoot
$Pyrun = Join-Path $PSScriptRoot 'pyrun.ps1'
if (-not (Test-Path -LiteralPath $Pyrun)) {
    Write-Host "missing $Pyrun" -ForegroundColor Red
    exit 2
}

# Whole-line tokens (pyrun.ps1): 'exact' or 'prefix*'. Prefixes carry the '*' so a
# changing rtt/counter value still matches the line.
$Expect = @(
    '[net] link up ip=10.0.2.15 gw=10.0.2.2*',
    '[net] icmp echo reply from 10.0.2.2*',
    '[net] icmp echo reply from 10.0.2.3*',
    '[net] dns example.com ->*',
    '[net] http GET example.com ->*',
    '[net] socket GET example.com ->*',
    'selftest net: PASS'
)

Write-Host '== net acceptance (virtio NIC + QEMU user-net) =='
$argv = @(
    '-Tag', $Tag,
    '-Cmdline', 'banix.selftest=net',
    '-Net',
    '-FsImg', $FsImg,
    '-TimeoutSec', "$TimeoutSec",
    '-Expect', ($Expect -join ';')
)
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Pyrun @argv | Out-Host
$rc = [int]$LASTEXITCODE
if ($rc -ne 0) {
    Write-Host "net acceptance FAILED (exit $rc)" -ForegroundColor Red
    exit 1
}

Write-Host 'net acceptance: PASS (ARP + IPv4 + ICMP round-trip against the emulated peer)' -ForegroundColor Green
exit 0
