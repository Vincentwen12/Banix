#Requires -Version 5.1
<#
    Banix -- real-Linux-userland acceptance (disk ext2 root)

    One command that proves a REAL Ubuntu binary runs on Banix: it builds the kernel,
    boots it with build\rootfs.img attached as a SECOND IDE disk (the kernel's ext2root
    mounts the disk's usr/bin->/usr/bin, usr->/usr, lib, lib64, etc), and asserts the
    self-test mode `linuxfs` end to end.

    Why this is the milestone and not a fixture: every program here is the same ELF as on
    a stock Ubuntu 22.04 box (python3.10 / bash), loaded through the real VFS (ext2 on the
    ATA disk), resolved by the real ld.so, and run against the Linux x86-64 ABI layer.
    The only thing the kernel supplies that a shell normally would is argv.

    What `linuxfs` spawns (include/kernel selftest.c -> st_linuxfs):
        /usr/bin/python3 --version                       -> "Python 3.10.4"
        /usr/bin/python3 -c "print('BANIX_PY_OK', 6*7)"  -> "BANIX_PY_OK 42"   (executes code)
        /usr/bin/python3 -c "import sys; ..."            -> "BANIX_PY_VER (3, 10)" (import machinery)
        /usr/bin/python3 -c "import random,json,..."     -> "BANIX_STDLIB_OK"  (stdlib imports)
        /usr/bin/python3 -c "os.listdir('/usr/bin')"     -> "BANIX_LIST_OK <n>" (getdents64 on disk)
        /usr/bin/python3 -c "open('/etc/ld.so.cache')"   -> "BANIX_READ_OK <n>" (open/read on disk)
        /usr/bin/bash -c "echo BANIX_BASH_OK"            -> "BANIX_BASH_OK"     (glibc shell)

    Tokens are matched as WHOLE LINES by pyrun.ps1 (see its header); '*' means prefix.

    Usage:
        powershell -ExecutionPolicy Bypass -File tools\linuxfs-selftest.ps1
        powershell -ExecutionPolicy Bypass -File tools\linuxfs-selftest.ps1 -NoBuild
        powershell -ExecutionPolicy Bypass -File tools\linuxfs-selftest.ps1 -FsImg build\rootfs.img

    Exit codes: 0 = PASS, 1 = FAIL (a token never appeared), 2/4 = prerequisite/build error.

    Pure ASCII, no BOM.
#>
[CmdletBinding()]
param(
    [string]$Tag = 'linuxfs',
    [string]$FsImg = 'build\rootfs.img',
    # python3 cold start + a 321-entry directory listing over ATA PIO is not fast; 320 s is
    # the measured value that lets all seven programs finish on the reference QEMU.
    [int]$TimeoutSec = 320,
    [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$Root   = Split-Path -Parent $PSScriptRoot
$Pyrun  = Join-Path $PSScriptRoot 'pyrun.ps1'
if (-not (Test-Path -LiteralPath $Pyrun)) { Write-Host "missing $Pyrun" -ForegroundColor Red; exit 2 }

# Whole-line tokens (see pyrun.ps1): 'exact' or 'prefix*'.
$Expect = @(
    'Python 3.10*',                 # any 3.10.x patch level
    'BANIX_PY_OK 42',
    'BANIX_PY_VER (3, 10)',
    'BANIX_STDLIB_OK',
    'BANIX_LIST_OK*',
    'BANIX_READ_OK*',
    'BANIX_BASH_OK',
    'selftest linuxfs: PASS'
)

$argv = @(
    '-Tag', $Tag,
    '-FsImg', $FsImg,
    '-Cmdline', 'banix.selftest=linuxfs',
    '-TimeoutSec', "$TimeoutSec",
    '-Expect', ($Expect -join ';')
)
if ($NoBuild) { $argv += '-NoBuild' }

& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $Pyrun @argv
exit $LASTEXITCODE
