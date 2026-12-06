#Requires -Version 5.1
<#
  boottime.ps1 -- measure how long boot actually takes, per stage.

  Why: "boot feels slow" is not measurable from a pasted serial log (no timestamps).
  This boots banix.img with COM1 on a TCP socket and stamps every line with the
  wall-clock offset since QEMU was spawned, then reports the first line of each
  known milestone plus the delta from the previous one.

  Usage:
    powershell -ExecutionPolicy Bypass -File tools\boottime.ps1
    powershell -ExecutionPolicy Bypass -File tools\boottime.ps1 -TimeoutSec 240

  The image must be one that reaches an interactive shell
  (BANIX_DIAG=BANIX_INTERACTIVE_SHELL + -Selftest user); with the default
  "banix.selftest=all" build this script instead stops after the selftest chain,
  which is still useful (it separates kernel-boot from selftest cost).

  Caveat: the stamp is taken when the bytes reach the host socket, so a stage is
  measured as "its first output arrived".  A stage that prints nothing until it is
  done (initramfs unpack) shows up as the gap right before its own line -- read the
  delta column, not the absolute one.

  Pure ASCII on purpose (repo convention).
#>
param(
    [string]$Img = 'build\banix.img',
    [int]$Port = 5531,
    [string]$Log = 'build\boottime.log',
    [int]$TimeoutSec = 180,
    [string]$Prompt = 'banix:/'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

# PS 5.1 has no Encoding.Latin1; ISO-8859-1 is byte-transparent.
$latin1 = [System.Text.Encoding]::GetEncoding(28591)

function Abs([string]$p) {
    if ([System.IO.Path]::IsPathRooted($p)) { return $p }
    return (Join-Path $Root $p)
}

$imgPath = Abs $Img
$diskPath = Join-Path $Root 'build\rootfs.img'
$codeFd = Join-Path $Root 'build\OVMF_CODE.fd'
$varsFd = Join-Path $Root 'build\OVMF_VARS.fd'
$qemu = 'D:\qemu\qemu-system-x86_64.exe'
$logPath = Abs $Log

foreach ($p in @($imgPath, $codeFd, $varsFd, $qemu)) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Host "missing: $p" -ForegroundColor Red; exit 2 }
}

$qargs = @('-M', 'pc', '-m', '512', '-smp', '1',
           '-drive', "if=pflash,format=raw,unit=0,file=$codeFd,readonly=on",
           '-drive', "if=pflash,format=raw,unit=1,file=$varsFd",
           '-drive', "file=$imgPath,format=raw,if=ide,index=0")
if (Test-Path -LiteralPath $diskPath) {
    $qargs += @('-drive', "if=ide,index=1,file=$diskPath,format=raw,media=disk")
}
$qargs += @('-no-reboot', '-no-shutdown', '-display', 'none', '-monitor', 'none',
            '-serial', "tcp:127.0.0.1:$Port,server,nowait")

$t0 = Get-Date
$proc = Start-Process -FilePath $qemu -ArgumentList $qargs -PassThru -WindowStyle Hidden

$client = New-Object System.Net.Sockets.TcpClient
$stream = $null
$records = New-Object System.Collections.ArrayList
$pending = ''
$sawPrompt = $false

try {
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        try { $client.Connect('127.0.0.1', $Port); break }
        catch {
            if ((Get-Date) -gt $deadline) { throw "cannot connect to qemu serial port $Port" }
            Start-Sleep -Milliseconds 200
        }
    }
    $stream = $client.GetStream()

    while (((Get-Date) - $t0).TotalSeconds -lt $TimeoutSec) {
        if ($stream.DataAvailable) {
            $buf = New-Object byte[] 8192
            $n = $stream.Read($buf, 0, $buf.Length)
            if ($n -gt 0) {
                $pending += $latin1.GetString($buf, 0, $n)
                while (($i = $pending.IndexOf("`n")) -ge 0) {
                    $line = $pending.Substring(0, $i).TrimEnd("`r")
                    $pending = $pending.Substring($i + 1)
                    if ($line.Trim().Length -gt 0) {
                        [void]$records.Add([pscustomobject]@{
                            T = ((Get-Date) - $t0).TotalSeconds
                            L = $line
                        })
                        if ($line.Contains($Prompt)) { $sawPrompt = $true }
                    }
                }
                if ($sawPrompt) { break }
            }
        } else {
            Start-Sleep -Milliseconds 10
        }
    }
}
finally {
    if ($stream -ne $null) { try { $stream.Close() } catch { } }
    try { $client.Close() } catch { }
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}

# Plain "seconds<TAB>line" so the file stays greppable/diffable.
$sb = New-Object System.Text.StringBuilder
foreach ($r in $records) { [void]$sb.AppendLine(("{0,8:F3}`t{1}" -f $r.T, $r.L)) }
[System.IO.File]::WriteAllText($logPath, $sb.ToString(), $latin1)

# Milestones in boot order.  A line may match several; first hit wins per label.
$marks = [ordered]@{
    'firmware first output' = 'SeaBIOS'
    'kernel: ACPI/PCI done' = '[rtc]'
    'kernel: interrupts up' = '[serial-rx]'
    'kernel: scheduler'     = '[sched] ready'
    'vfs: initramfs unpack' = 'initramfs: unpacked'
    'fs: rootfs ext2 super' = 'ext2 superblock'
    'fs: ext2root mounted'  = '[ext2root] mounted'
    'fs: procfs'            = '[procfs] mounted'
    'selftest begin'        = 'selftest: begin'
    'selftest end'          = 'selftest: ALL PASSED'
    'init: started'         = 'init: started'
    'shell ready'           = $Prompt
}

$rows = New-Object System.Collections.ArrayList
$prev = 0.0
foreach ($k in $marks.Keys) {
    $needle = $marks[$k]
    $hit = $records | Where-Object { $_.L.Contains($needle) } | Select-Object -First 1
    if ($hit -eq $null) {
        [void]$rows.Add([pscustomobject]@{ Stage = $k; At = $null; Delta = $null })
    } else {
        [void]$rows.Add([pscustomobject]@{ Stage = $k; At = $hit.T; Delta = ($hit.T - $prev) })
        $prev = $hit.T
    }
}

Write-Host ''
Write-Host ('--- boot stages (wall clock since QEMU spawn) ---') -ForegroundColor Cyan
Write-Host ('  {0,-24} {1,9} {2,9}' -f 'stage', 'at (s)', 'delta (s)')
foreach ($r in $rows) {
    if ($r.At -eq $null) {
        Write-Host ('  {0,-24} {1,9} {2,9}' -f $r.Stage, '-', '-') -ForegroundColor DarkGray
    } else {
        Write-Host ('  {0,-24} {1,9:F2} {2,9:F2}' -f $r.Stage, $r.At, $r.Delta)
    }
}

$total = if ($records.Count -gt 0) { $records[$records.Count - 1].T } else { 0 }
Write-Host ''
if ($sawPrompt) {
    Write-Host ('  prompt seen at {0:F2} s' -f $prev) -ForegroundColor Green
} else {
    Write-Host ('  prompt NOT seen within {0} s (last output at {1:F2} s)' -f $TimeoutSec, $total) -ForegroundColor Yellow
}
Write-Host ("  raw log : " + $logPath)
