#Requires -Version 5.1
<#
    Banix -- writable + PERSISTENT disk root acceptance (stage 8)

    Boots the SAME disk image TWICE with `banix.selftest=rwfs` and requires the on-disk
    counter to advance by exactly one:

        boot 1:  BANIX_PERSIST_COUNT n
        boot 2:  BANIX_PERSIST_COUNT n+1     (same build/rootfs.img, fresh QEMU, no rebuild)

    This is the difference between a real writable root and a tmpfs/overlay "writable root":
    an overlay would come back missing/zero on boot 2 and fail the n+1 check.

    Each boot also checks, through the real VFS against the ATA ext2 disk:
        * cross-block write (3*4096+123 bytes) + byte-exact read-back
        * sparse hole (lseek past EOF) reads back as zeros, existing bytes untouched
        * unlink + recreate the same name + read-back
        * mkdir / rmdir(non-empty)=ENOTEMPTY / unlink / rmdir

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\rwfs-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\rwfs-selftest.ps1 -FsImg build\rootfs.img

    Exit codes: 0 = PASS, 1 = FAIL, 2/4 = prerequisite/build error.

    Pure ASCII, no BOM.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'rwfs',
    [string]$FsImg = 'build\rootfs.img',
    # No user programs are spawned here; ATA PIO writes are fast. 180 s is generous.
    [int]$TimeoutSec = 180
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root   = Split-Path -Parent $PSScriptRoot
$Pyrun  = Join-Path $PSScriptRoot 'pyrun.ps1'
if (-not (Test-Path -LiteralPath $Pyrun)) {
    Write-Host "missing $Pyrun" -ForegroundColor Red
    exit 2
}

$Log     = Join-Path $Root "build\gate\pyrun-$Tag.log"
$Scratch = Join-Path $Root 'build\_scratch'
New-Item -ItemType Directory -Force -Path $Scratch | Out-Null

# Whole-line tokens (see pyrun.ps1): 'exact' or 'prefix*'.
$Expect = @(
    '[rwfs] cross-block rw OK*',
    '[rwfs] sparse/hole write OK',
    '[rwfs] unlink+recreate OK',
    '[rwfs] mkdir/rmdir OK',
    'BANIX_PERSIST_COUNT*',
    'selftest rwfs: PASS'
)

function Invoke-Boot([switch]$NoBuild) {
    $argv = @(
        '-Tag', $Tag,
        '-FsImg', $FsImg,
        '-TimeoutSec', "$TimeoutSec",
        '-Expect', ($Expect -join ';')
    )
    if ($NoBuild) {
        $argv += '-NoBuild'
    } else {
        $argv += @('-Cmdline', 'banix.selftest=rwfs')
    }

    if (Test-Path -LiteralPath $Log) { Remove-Item -LiteralPath $Log -Force }

    # Stream the child's output to the console (Out-Host, NOT the pipeline) so the
    # function's only pipeline output is the exit code.
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Pyrun @argv | Out-Host
    return [int]$LASTEXITCODE
}

function Read-Counter([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $hit = Select-String -Path $Path -Pattern '^BANIX_PERSIST_COUNT ([0-9]+)$' |
           Select-Object -Last 1
    if ($null -eq $hit) { return $null }
    return [int]$hit.Matches[0].Groups[1].Value
}

Write-Host '== rwfs boot 1 (build + write) =='
$rc1 = Invoke-Boot
if ($rc1 -ne 0) {
    Write-Host "boot 1 FAILED (exit $rc1)" -ForegroundColor Red
    exit 1
}
$Boot1Log = Join-Path $Scratch 'rwfs-boot1.log'
Copy-Item -LiteralPath $Log -Destination $Boot1Log -Force
$n1 = Read-Counter $Boot1Log
if ($null -eq $n1) {
    Write-Host 'boot 1: no BANIX_PERSIST_COUNT line' -ForegroundColor Red
    exit 1
}

Write-Host '== rwfs boot 2 (same disk image, NO rebuild) =='
$rc2 = Invoke-Boot -NoBuild
if ($rc2 -ne 0) {
    Write-Host "boot 2 FAILED (exit $rc2)" -ForegroundColor Red
    exit 1
}
$n2 = Read-Counter $Log
if ($null -eq $n2) {
    Write-Host 'boot 2: no BANIX_PERSIST_COUNT line' -ForegroundColor Red
    exit 1
}

Write-Host ("counter: boot1={0} boot2={1}" -f $n1, $n2)
if ($n2 -ne ($n1 + 1)) {
    Write-Host 'PERSISTENCE FAILED: boot 2 must read boot 1 value and write n+1' -ForegroundColor Red
    exit 1
}

Write-Host 'rwfs acceptance: PASS (disk ext2 writable + persistent across reboot)' -ForegroundColor Green
exit 0
