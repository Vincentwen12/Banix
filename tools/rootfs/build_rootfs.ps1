#Requires -Version 5.1
<#
  tools\rootfs\build_rootfs.ps1 -- one command: package list in, bootable rootfs image out.

  Usage:
      powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
      powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1 -DryRun
      powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1 -Offline
      powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1 -Size 256M -Out build\rootfs-small.img

  What it does -- every step prints the exact command line before running it and the
  exit code after:
      1. read tools\rootfs\packages.txt   (one package per line, '#' comments, blanks ok)
      2. python fetch_deps.py --packages "<list>"
             breadth-first over Depends, download .deb, unpack, materialise symlinks,
             write configs and generate /etc/ld.so.cache
      3. assert rootfs\etc\ld.so.cache exists and is non-empty (without it every
         DT_NEEDED lookup fails at runtime and it looks like "the program is missing")
      4. python ext2_mkfs.py --manifest fs_manifest.txt --size <Size> ... <Out>
             assemble the ext2 image in memory and re-parse it (its own self-check)
      5. report the image size, and warn when it is big for a Limine module (RAM cost)

  Ends with "RESULT: PASS" or "RESULT: FAIL (exit N)", same as tools\dev.ps1.

  Adding a package later is a one-file edit: put the name in packages.txt and run this
  script again (see README.md, "Adding a package").

  Pure ASCII and deliberately NO BOM -- same rule as build.ps1: a non-ASCII .ps1 read
  under an ANSI/GBK code page can be mangled or swallow the following statement.
#>
[CmdletBinding()]
param(
    # Package list to build from.  Default: tools\rootfs\packages.txt
    [string]$PackagesFile = '',
    # Output image.  Default: <repo>\build\rootfs.img (build.ps1 picks it up as a module)
    [string]$Out = '',
    # ext2 geometry.  Default 256M, NOT 512M: the image travels as a Limine module and
    # the bootloader loads the whole FILE into RAM, so the file size is guest RAM.
    # Measured payload of packages.txt (python3+bash+coreutils, 1339 files) is about
    # 22342 blocks * 4096 = 91.5 MiB of used blocks; the image only has to be big enough
    # for that.  256M keeps real multi-group coverage (65536/512 = 128 groups) and still
    # fits a 512 MiB guest (usable RAM is ~457 MiB here).  Use -Size 512M only when you
    # are testing geometry rather than booting it.
    [string]$Size = '256M',
    [int]$BlockSize = 4096,
    [int]$BlocksPerGroup = 512,
    [int]$InodesPerGroup = 256,
    # Unpack from the debs\ cache only (no downloads) -- useful offline/CI.
    [switch]$Offline,
    # Print the plan and the exact command lines, run nothing.
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root      = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)   # repo root
$RootfsDir = $PSScriptRoot                                           # tools\rootfs
$BuildDir  = Join-Path $Root 'build'

if ([string]::IsNullOrEmpty($PackagesFile)) { $PackagesFile = Join-Path $RootfsDir 'packages.txt' }
if ([string]::IsNullOrEmpty($Out))          { $Out = Join-Path $BuildDir 'rootfs.img' }

function Finish([int]$Code, [string]$Message) {
    if ($Message -ne '') { Write-Host $Message -ForegroundColor Red }
    if ($Code -eq 0) {
        Write-Host 'RESULT: PASS' -ForegroundColor Green
    } else {
        Write-Host ("RESULT: FAIL (exit " + $Code + ")") -ForegroundColor Red
    }
    exit $Code
}

function Invoke-Step([string]$Label, [string[]]$Argv) {
    Write-Host ("--- " + $Label) -ForegroundColor Cyan
    Write-Host ("    " + ($Argv -join ' '))
    if ($DryRun) {
        Write-Host '    (dry run: not executed)'
        return 0
    }
    $text = & $Argv[0] @($Argv[1..($Argv.Count - 1)]) 2>&1
    $rc = $LASTEXITCODE
    foreach ($line in $text) { Write-Host ("    " + $line) }
    Write-Host ("    exit " + $rc)
    return $rc
}

# ---- 0) resolve python the same way build.ps1 does -------------------------------
$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) { Finish 2 'python not found; make sure it is on PATH' }
$Python = $pythonCmd.Source
Write-Host ("--- python: " + $Python)
Write-Host ("--- repo  : " + $Root)

# ---- 1) package list ------------------------------------------------------------
if (-not (Test-Path -LiteralPath $PackagesFile)) {
    Finish 2 ("missing package list: " + $PackagesFile)
}
$pkgs = @()
foreach ($line in (Get-Content -LiteralPath $PackagesFile)) {
    $t = $line.Trim()
    if ($t -eq '' -or $t.StartsWith('#')) { continue }
    $pkgs += $t
}
if ($pkgs.Count -eq 0) {
    Finish 2 ("no package names in " + $PackagesFile)
}
$pkgArg = ($pkgs -join ' ')
Write-Host ("--- packages: " + $PackagesFile + "  (" + $pkgs.Count + " names)") -ForegroundColor Cyan
Write-Host ("    " + $pkgArg)

# ---- 2) fetch + unpack ----------------------------------------------------------
$fetchArgv = @($Python, (Join-Path $RootfsDir 'fetch_deps.py'), '--packages', $pkgArg)
if ($Offline) { $fetchArgv += '--offline' }
$rc = Invoke-Step 'fetch_deps.py (resolve Depends, download, unpack, ld.so.cache)' $fetchArgv
if ($rc -ne 0) { Finish 3 'fetch_deps.py failed' }

# ---- 3) ld.so.cache must be there and non-empty ---------------------------------
$cache = Join-Path $RootfsDir 'rootfs\etc\ld.so.cache'
if ($DryRun) {
    Write-Host ("--- ld.so.cache check (dry run): " + $cache) -ForegroundColor Cyan
} else {
    if (-not (Test-Path -LiteralPath $cache)) {
        Finish 4 ("missing " + $cache + " (the dynamic loader cache is generated by fetch_deps.py)")
    }
    $cacheLen = (Get-Item -LiteralPath $cache).Length
    if ($cacheLen -le 0) { Finish 4 ($cache + " is empty") }
    Write-Host ("--- ld.so.cache: " + $cacheLen + " bytes") -ForegroundColor Cyan
}

# ---- 4) ext2 image -------------------------------------------------------------
$manifest = Join-Path $RootfsDir 'fs_manifest.txt'
$mkArgv = @($Python, (Join-Path $RootfsDir 'ext2_mkfs.py'),
            '--manifest', $manifest,
            '--size', $Size,
            '--block-size', "$BlockSize",
            '--blocks-per-group', "$BlocksPerGroup",
            '--inodes-per-group', "$InodesPerGroup",
            $Out)
$rc = Invoke-Step 'ext2_mkfs.py (manifest -> ext2 image, with self-check)' $mkArgv
if ($rc -ne 0) { Finish 5 'ext2_mkfs.py failed' }

# ---- 5) report ------------------------------------------------------------------
if ($DryRun) {
    Write-Host ("--- would write: " + $Out) -ForegroundColor Cyan
    Finish 0 ''
}
if (-not (Test-Path -LiteralPath $Out)) { Finish 6 ("ext2_mkfs.py reported success but " + $Out + " is missing") }
$imgBytes = (Get-Item -LiteralPath $Out).Length
$imgMiB   = [math]::Round($imgBytes / 1MB, 1)
Write-Host ("--- image: " + $Out) -ForegroundColor Cyan
Write-Host ("    " + $imgBytes + " bytes (" + $imgMiB + " MiB)")
# The whole FILE is loaded into RAM by the bootloader, so the file size IS the RAM cost.
# 457 MiB is the measured usable RAM of the reference guest (512 MiB VM); the switch
# below is the honest budget check, not a style preference.
$ramBudgetMiB = 457
if ($imgMiB -gt $ramBudgetMiB) {
    Write-Host ("    ERROR-ish WARNING: " + $imgMiB + " MiB does not fit the " + $ramBudgetMiB +
                " MiB usable-RAM budget -- this image cannot be booted as a Limine module.") -ForegroundColor Red
    Write-Host '    Shrink it (-Size 128M is enough for this package set) or drop python3 to' -ForegroundColor Yellow
    Write-Host '    python3-minimal in packages.txt.' -ForegroundColor Yellow
} else {
    Write-Host ("    fits the " + $ramBudgetMiB + " MiB usable-RAM budget (module RAM cost = file size;" +
                " the ext2 metadata/payload actually used is smaller).")
}
Finish 0 ''
