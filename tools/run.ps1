#Requires -Version 5.1
<#
    Banix - interactive QEMU run (run.ps1)

    Purpose: start the Banix image by hand for debugging. The serial port is muxed onto
             stdio (-serial mon:stdio) and the default display is gtk; press Return to see
             serial output, Ctrl+C to quit. -Debug adds -s -S so QEMU waits for a gdb
             connection.

    Examples:
        powershell -ExecutionPolicy Bypass -File tools\run.ps1
        powershell -ExecutionPolicy Bypass -File tools\run.ps1 -Debug
        powershell -ExecutionPolicy Bypass -File tools\run.ps1 -Display sdl

    Exit codes: QEMU's own exit code; 2 when a prerequisite (QEMU / OVMF / image) is missing.

    ENCODING: this file is deliberately PURE ASCII and has NO BOM, so it parses identically
    under GBK / Windows-1252 / UTF-8.

    NOTE: there is intentionally NO [CmdletBinding()] here. It injects the common parameter
    -Debug, which collides with our own [switch]$Debug and fails at invocation with
    "A parameter with the name 'Debug' was defined multiple times for the command".
#>
param(
    [int]$MemoryMB = 512,
    [string]$Display = 'gtk',
    [switch]$Debug,
    [string]$Qemu = 'D:\qemu\qemu-system-x86_64.exe',
    # Remaining parameters are overrides; defaults match the spec.
    [string]$ImagePath = "",
    [string]$OvmfCode = 'D:\qemu\share\edk2-x86_64-code.fd',
    [string]$OvmfVars = 'D:\qemu\share\edk2-i386-vars.fd'
)

[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'Stop'

function ConvertTo-QemuPath {
    param([string]$Path)
    return ($Path -replace '\\', '/')
}

function Write-RunFail {
    param([string]$Message)
    Write-Host "[run] ERROR: $Message" -ForegroundColor Red
    exit 2
}

$Root = Split-Path -Parent $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }
$BuildDir = Join-Path $Root 'build'

if (-not $ImagePath) {
    $ImagePath = Join-Path $BuildDir 'banix.img'
} elseif (-not [System.IO.Path]::IsPathRooted($ImagePath)) {
    $ImagePath = Join-Path $Root $ImagePath
}

if (-not (Test-Path -LiteralPath $Qemu -PathType Leaf)) { Write-RunFail "QEMU not found: $Qemu" }
if (-not (Test-Path -LiteralPath $OvmfCode -PathType Leaf)) { Write-RunFail "OVMF code firmware not found: $OvmfCode" }
if (-not (Test-Path -LiteralPath $OvmfVars -PathType Leaf)) { Write-RunFail "OVMF vars firmware not found: $OvmfVars" }
if (-not (Test-Path -LiteralPath $ImagePath -PathType Leaf)) {
    Write-Host "[run] ERROR: image not found: $ImagePath" -ForegroundColor Red
    Write-Host "[run]        run build.ps1 first to produce build\banix.img." -ForegroundColor Red
    exit 2
}

# Never write into D:\qemu\share: only read from there. The writable vars copy is
# re-created on every run.
New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null
$codeFw = Join-Path $BuildDir 'OVMF_CODE.fd'
$varsFw = Join-Path $BuildDir 'OVMF_VARS.fd'
if (-not (Test-Path -LiteralPath $codeFw)) {
    Copy-Item -LiteralPath $OvmfCode -Destination $codeFw -Force
    Write-Host "[run] copied OVMF code -> $codeFw"
}
Copy-Item -LiteralPath $OvmfVars -Destination $varsFw -Force
Write-Host "[run] refreshed OVMF vars -> $varsFw"

# Trap: in PowerShell the comma operator binds tighter than '+', so these concatenations
# must be computed into variables first.
$codeDrive = 'if=pflash,format=raw,unit=0,file=' + (ConvertTo-QemuPath $codeFw) + ',readonly=on'
$varsDrive = 'if=pflash,format=raw,unit=1,file=' + (ConvertTo-QemuPath $varsFw)
$imgDrive = 'file=' + (ConvertTo-QemuPath $ImagePath) + ',format=raw,if=ide,index=0'

$qemuArgs = New-Object 'System.Collections.Generic.List[string]'
$qemuArgs.Add('-M')
$qemuArgs.Add('pc')
$qemuArgs.Add('-m')
$qemuArgs.Add([string]$MemoryMB)
$qemuArgs.Add('-smp')
$qemuArgs.Add('1')
$qemuArgs.Add('-drive')
$qemuArgs.Add($codeDrive)
$qemuArgs.Add('-drive')
$qemuArgs.Add($varsDrive)
$qemuArgs.Add('-drive')
$qemuArgs.Add($imgDrive)
$qemuArgs.Add('-serial')
$qemuArgs.Add('mon:stdio')
$qemuArgs.Add('-display')
$qemuArgs.Add($Display)
if ($Debug) {
    $qemuArgs.Add('-s')
    $qemuArgs.Add('-S')
}

Write-Host ("[run] " + $Qemu + " " + (($qemuArgs | ForEach-Object { $_ }) -join ' '))
Write-Host "[run] image: $ImagePath"
if ($Debug) {
    Write-Host "[run] -Debug: -s -S added; QEMU is paused waiting for gdb (target remote :1234), type c to continue" -ForegroundColor Yellow
}
Write-Host "[run] press Return to switch to serial output; Ctrl+C to quit." -ForegroundColor DarkGray

$code = 0
try {
    & $Qemu @qemuArgs
    if ($null -ne $LASTEXITCODE) { $code = $LASTEXITCODE }
} catch {
    Write-Host "[run] ERROR: failed to run QEMU: $($_.Exception.Message)" -ForegroundColor Red
    exit 2
}

exit $code
