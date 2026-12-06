#Requires -Version 5.1
<#
  tools\dev.ps1 -- one command for the everyday Banix loop.

  Usage (from the repo root):
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 build [build.ps1 args...]
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 run   [options]
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 fs    [options]   # run WITH the rootfs disk
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 all   [options]
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 dyn   [options]
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 gate
      powershell -ExecutionPolicy Bypass -File tools\dev.ps1 trace <DIAG_NAME>

  Options (any command that boots; picked out of the remaining args):
      -Tag <name>        build directory (DEFAULT: "dev").  Always set on purpose:
                         two untagged builds delete each other's build\obj.
      -Cmdline <text>    kernel cmdline (DEFAULT for run: banix.selftest=none)
      -TimeoutSec <n>    how long to let the VM run before it is stopped (DEFAULT 60)
      -Interactive       attach the serial console to THIS terminal (-nographic)
                         instead of running headless with a log file.
                         Quit the VM with  Ctrl-A  then  X.
      -Disk <path>       attach a raw disk as the 2nd IDE drive.  "fs" defaults to
                         build\rootfs.img (that is what "run python3" needs: the
                         kernel mounts /usr /lib /lib64 /etc from it).
      -Log <path>        headless serial log (DEFAULT build\gate\dev-<tag>.log)
      -NoBuild           boot the existing image (do not rebuild)
      -Extra '<args>'    extra raw build.ps1 arguments, e.g. -Extra '-Hardened'

  Why this script exists: build.ps1 and boottest.ps1 are the primitives, but boottest
  cannot attach a second disk, and a raw qemu-system-x86_64 line is 8 arguments long.
  This wraps both, always passes -Tag, and always checks that the boot image is not
  older than the kernel ELF (a stale ESP is the classic way to get a FALSE pass).

  Pure ASCII, NO BOM -- same rule as build.ps1: a non-ASCII .ps1 read under an
  ANSI/GBK code page can be mangled or swallow the following statement.
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command = 'build',
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root     = Split-Path -Parent $PSScriptRoot
$BuildPs1 = Join-Path $Root 'build.ps1'
$GatePs1  = Join-Path $Root 'build\gate\run-gate.ps1'
$Qemu     = 'D:\qemu\qemu-system-x86_64.exe'

# ---------------------------------------------------------------- option parsing
$Tag        = 'dev'
$Cmdline    = $null
$TimeoutSec = 60
$Interactive = $false
$Disk       = $null
$Log        = $null
$NoBuild    = $false
$Extra      = ''
$BootArgs   = @()      # everything not recognised as an option is kept for build.ps1

for ($i = 0; $i -lt $Rest.Count; $i++) {
    $a = $Rest[$i]
    switch -Regex ($a) {
        '^-Tag$'         { $i++; $Tag = $Rest[$i]; continue }
        '^-Cmdline$'     { $i++; $Cmdline = $Rest[$i]; continue }
        '^-TimeoutSec$'  { $i++; $TimeoutSec = [int]$Rest[$i]; continue }
        '^-Disk$'        { $i++; $Disk = $Rest[$i]; continue }
        '^-Log$'         { $i++; $Log = $Rest[$i]; continue }
        '^-Extra$'       { $i++; $Extra = $Rest[$i]; continue }
        '^-Interactive$' { $Interactive = $true; continue }
        '^-NoBuild$'     { $NoBuild = $true; continue }
        default          { $BootArgs += $a }
    }
}

function Strip-Ansi([string]$Text) {
    if ($null -eq $Text) { return '' }
    return [regex]::Replace($Text, ([char]27 + '\[[0-9;]*[A-Za-z]'), '')
}

function Invoke-Step([string]$Label, [string[]]$Argv) {
    Write-Host ("--- " + $Label) -ForegroundColor Cyan
    Write-Host ("    " + ($Argv -join ' '))
    $params = @()
    if ($Argv.Count -gt 1) { $params = $Argv[1..($Argv.Count - 1)] }
    $out  = & $Argv[0] @params 2>&1 | ForEach-Object { Strip-Ansi "$_" }
    $code = $LASTEXITCODE
    if ($null -eq $code) { $code = 0 }
    if ($out) { $out | ForEach-Object { Write-Host $_ } }
    Write-Host ("    exit=" + $code)
    return [int]$code
}

function New-PsArgv([string]$Script, [string[]]$ExtraArgs) {
    return @('powershell.exe', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $Script) + $ExtraArgs
}

# build.ps1 argv, always carrying -Tag (the whole point: never run untagged here)
function Build-Argv() {
    $argv = @('-Tag', $Tag)
    if ($Cmdline) { $argv += @('-Cmdline', $Cmdline) }
    if ($Extra)   { $argv += ($Extra -split '\s+') }
    $argv += $BootArgs
    return (New-PsArgv $BuildPs1 $argv)
}

function Get-BuildDir() { return (Join-Path $Root ('build\' + $Tag)) }

# ---------------------------------------------------------------- the VM
function Start-Banix() {
    $bd = Get-BuildDir
    $img = Join-Path $bd 'banix.img'
    if (-not (Test-Path -LiteralPath $img)) {
        Write-Host ("missing boot image: " + $img) -ForegroundColor Red
        return 3
    }

    # A stale ESP is the classic FALSE pass: the image must not be older than the ELF.
    $elf = Join-Path $bd 'banix.elf'
    if (Test-Path -LiteralPath $elf) {
        $ti = (Get-Item -LiteralPath $img).LastWriteTime
        $te = (Get-Item -LiteralPath $elf).LastWriteTime
        Write-Host ("--- freshness: elf=" + $te.ToString('HH:mm:ss') + " img=" + $ti.ToString('HH:mm:ss'))
        if ($ti -lt $te) {
            Write-Host 'REFUSING TO BOOT: banix.img is OLDER than banix.elf (stale ESP)' -ForegroundColor Red
            return 3
        }
    }

    $ovmd = $bd
    if (-not (Test-Path -LiteralPath (Join-Path $ovmd 'OVMF_CODE.fd'))) { $ovmd = Join-Path $Root 'build\lead' }
    if (-not (Test-Path -LiteralPath (Join-Path $ovmd 'OVMF_CODE.fd'))) {
        Write-Host 'missing OVMF_CODE.fd (build once with this tag first)' -ForegroundColor Red
        return 3
    }

    $log = $Log
    if (-not $log) { $log = Join-Path $Root ('build\gate\dev-' + $Tag + '.log') }

    $q = @('-M', 'pc', '-m', '512', '-smp', '1',
           '-drive', ('if=pflash,format=raw,unit=0,file=' + (Join-Path $ovmd 'OVMF_CODE.fd') + ',readonly=on'),
           '-drive', ('if=pflash,format=raw,unit=1,file=' + (Join-Path $ovmd 'OVMF_VARS.fd')),
           '-drive', ('file=' + $img + ',format=raw,if=ide,index=0'),
           '-no-reboot', '-no-shutdown')
    if ($Disk) {
        $q += @('-drive', ('if=ide,index=1,file=' + $Disk + ',format=raw,media=disk'))
    }
    if ($Interactive) {
        $q += @('-nographic')
        Write-Host '--- interactive serial console. Quit the VM with  Ctrl-A  then  X' -ForegroundColor Yellow
        Write-Host ('    ' + $Qemu + ' ' + ($q -join ' '))
        & $Qemu @q
        return 0
    }

    $q += @('-display', 'none', '-serial', ('file:' + $log), '-monitor', 'none')
    Write-Host ("--- VM headless; serial -> " + $log)
    Write-Host ("    timeout " + $TimeoutSec + "s")
    $p = Start-Process -FilePath $Qemu -ArgumentList $q -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds $TimeoutSec
    if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force }
    Write-Host '--- serial (filtered) ---'
    $pat = 'ext2root|linux\] spawn|selftest:|ALL PASSED|FAILED|panic|page fault|undefined symbols|Python |shell'
    Get-Content -LiteralPath $log -ErrorAction SilentlyContinue |
        Select-String -Pattern $pat |
        ForEach-Object { Write-Host ('    ' + $_.Line) }
    Write-Host ("--- full log: " + $log)

    # A VM that ran is NOT a test that passed.  Scan the log for the two signatures that
    # mean the run was red, and say so with a non-zero exit -- otherwise this wrapper
    # hands out exactly the FALSE PASS the freshness check above was added to prevent.
    $text = Get-Content -LiteralPath $log -ErrorAction SilentlyContinue
    $red = $text | Select-String -Pattern 'selftest: FAILED|panic:|kernel-mode page fault|CRASH DUMP'
    if ($red) {
        Write-Host '--- RED SIGNATURE(S) IN LOG:' -ForegroundColor Red
        $red | ForEach-Object { Write-Host ('    ' + $_.Line) -ForegroundColor Red }
        return 4
    }
    return 0
}

# ---------------------------------------------------------------- dispatch
$rc = 0
switch ($Command.ToLower()) {
    'build' {
        $rc = Invoke-Step 'build.ps1' (Build-Argv)
    }
    'run' {
        if (-not $Cmdline) { $Cmdline = 'banix.selftest=none' }
        if (-not $NoBuild) { $rc = Invoke-Step 'build.ps1' (Build-Argv) }
        if ($rc -eq 0) { $rc = Start-Banix }
    }
    'fs' {
        if (-not $Cmdline) { $Cmdline = 'banix.selftest=none' }
        if (-not $Disk) { $Disk = Join-Path $Root 'build\rootfs.img' }
        if (-not $NoBuild) { $rc = Invoke-Step 'build.ps1' (Build-Argv) }
        if ($rc -eq 0) { $rc = Start-Banix }
    }
    'all' {
        $Cmdline = 'banix.selftest=all'
        if (-not $NoBuild) { $rc = Invoke-Step 'build.ps1' (Build-Argv) }
        if ($rc -eq 0) { $rc = Start-Banix }
    }
    'dyn' {
        $Cmdline = 'banix.selftest=linuxdyn'
        if (-not $NoBuild) { $rc = Invoke-Step 'build.ps1' (Build-Argv) }
        if ($rc -eq 0) { $rc = Start-Banix }
    }
    'gate' {
        $rc = Invoke-Step 'run-gate.ps1' (New-PsArgv $GatePs1 @())
    }
    'trace' {
        if ($BootArgs.Count -lt 1) {
            Write-Host 'usage: dev.ps1 trace <DIAG_NAME>' -ForegroundColor Red
            exit 2
        }
        $env:BANIX_DIAG = $BootArgs[0]
        Write-Host ("--- BANIX_DIAG=" + $env:BANIX_DIAG) -ForegroundColor Cyan
        if (-not $NoBuild) { $rc = Invoke-Step 'build.ps1 (trace)' (Build-Argv) }
        if ($rc -eq 0) { $rc = Start-Banix }
    }
    default {
        Write-Host ("unknown command: " + $Command) -ForegroundColor Red
        Write-Host 'commands: build [args] | run | fs | all | dyn | gate | trace <name>'
        Write-Host 'options : -Tag <t> -Cmdline <c> -TimeoutSec <n> -Interactive -Disk <p> -Log <p> -NoBuild -Extra <args>'
        exit 2
    }
}

if ($rc -eq 0) {
    Write-Host 'RESULT: PASS' -ForegroundColor Green
} else {
    Write-Host ("RESULT: FAIL (exit " + $rc + ")") -ForegroundColor Red
}
exit $rc
