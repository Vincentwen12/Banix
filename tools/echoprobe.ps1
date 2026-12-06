#Requires -Version 5.1
<#
  echoprobe.ps1 -- throwaway probe: boot banix.img with the serial port on a TCP
  socket, type a fixed key script, and dump exactly what came back.

  Why a TCP chardev instead of -nographic: -nographic takes the host console, so a
  script cannot inject keystrokes.  "-serial tcp:...,server,nowait" is bidirectional:
  everything the guest writes is read from the socket, and everything written to the
  socket lands on COM1 as RX bytes -- the same path a human keyboard uses
  (serial_rx_poll -> console_in_push).

  Purpose: answer "is the echo duplicated, and by whom" with bytes instead of
  squinting at a pasted terminal log.  Output:
    build\echoprobe.log          raw stream
    build\echoprobe.visible.log  same stream with CR shown as <CR>

  Pure ASCII on purpose (repo convention): it must parse under any host code page.
#>
param(
    [string]$Img = 'build\banix.img',
    [int]$Port = 5531,
    [string]$Log = 'build\echoprobe.log',
    [int]$PromptWaitSec = 45
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot

# PS 5.1 has no Encoding.Latin1 (.NET Framework); ISO-8859-1 is byte-transparent,
# which is exactly what a terminal stream needs (no U+FFFD substitution).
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
$visPath = [System.IO.Path]::ChangeExtension($logPath, '.visible.log')

foreach ($p in @($imgPath, $codeFd, $varsFd, $diskPath, $qemu)) {
    if (-not (Test-Path -LiteralPath $p)) { Write-Host "missing: $p" -ForegroundColor Red; exit 2 }
}

$qargs = @('-M', 'pc', '-m', '512', '-smp', '1',
           '-drive', "if=pflash,format=raw,unit=0,file=$codeFd,readonly=on",
           '-drive', "if=pflash,format=raw,unit=1,file=$varsFd",
           '-drive', "file=$imgPath,format=raw,if=ide,index=0",
           '-drive', "if=ide,index=1,file=$diskPath,format=raw,media=disk",
           '-no-reboot', '-no-shutdown', '-display', 'none', '-monitor', 'none',
           '-serial', "tcp:127.0.0.1:$Port,server,nowait")

Write-Host "qemu: -serial tcp:127.0.0.1:$Port"
$proc = Start-Process -FilePath $qemu -ArgumentList $qargs -PassThru -WindowStyle Hidden

$client = New-Object System.Net.Sockets.TcpClient
$stream = $null
$sb = New-Object System.Text.StringBuilder

function Pump([int]$ms) {
    $end = (Get-Date).AddMilliseconds($ms)
    while ((Get-Date) -lt $end) {
        if ($script:stream.DataAvailable) {
            $buf = New-Object byte[] 8192
            $n = $script:stream.Read($buf, 0, $buf.Length)
            if ($n -gt 0) {
                [void]$script:sb.Append($script:latin1.GetString($buf, 0, $n))
            }
        } else {
            Start-Sleep -Milliseconds 15
        }
    }
}

function Send-Text([string]$s) {
    Write-Host ("  >> " + ($s -replace "`r", '<CR>'))
    $b = $script:latin1.GetBytes($s)
    $script:stream.Write($b, 0, $b.Length)
    $script:stream.Flush()
}

function Wait-For([string]$needle, [int]$sec) {
    $end = (Get-Date).AddSeconds($sec)
    while ((Get-Date) -lt $end) {
        Pump 400
        if ($script:sb.ToString().Contains($needle)) { return $true }
    }
    return $false
}

try {
    $deadline = (Get-Date).AddSeconds(30)
    while ($true) {
        try {
            $client.Connect('127.0.0.1', $Port)
            break
        } catch {
            if ((Get-Date) -gt $deadline) { throw "cannot connect to qemu serial port $Port" }
            Start-Sleep -Milliseconds 200
        }
    }
    $stream = $client.GetStream()

    # 1) native shell prompt
    if (Wait-For 'banix:/' $PromptWaitSec) { Write-Host 'shell prompt seen' -ForegroundColor Green }
    else { Write-Host 'shell prompt never appeared' -ForegroundColor Yellow }
    Pump 800

    # 2) shell-level markers: 1 echo + 1 program output is CORRECT (2 occurrences)
    Send-Text "echo MARKER-A`r"; Pump 2000
    Send-Text "echo MARKER-B`r"; Pump 2000

    # 3) the readline case: python REPL.  Startup is slow here (dyn-link + site.py
    # over ext2), so wait for the prompt -- typing before readline is active would
    # measure the wrong layer.
    Send-Text "python3`r"
    if (Wait-For '>>> ' 60) { Write-Host 'python prompt seen' -ForegroundColor Green }
    else { Write-Host 'python prompt never appeared (readline layer untested)' -ForegroundColor Yellow }
    Pump 500

    # In a correct tty exactly ONE copy of this line may appear: readline echoes it
    # itself (it has set ICANON/ECHO off), so the kernel must stay quiet.
    Send-Text "print(4242)`r"; Pump 4000
    # The original bug report showed the parens/quotes arriving mangled
    # ("print(\"123:)" ...): a full line has to come back byte-identical.
    Send-Text ('print("a(b)c[1]{2}")' + "`r"); Pump 4000
    Send-Text "exit()`r";      Pump 5000

    # After the REPL leaves, readline restores termios (ICANON|ECHO).  The native
    # shell must still work in that state: MARKER-C has to show up twice
    # (one kernel echo + one program output), same as MARKER-A.
    Send-Text "echo MARKER-C`r"; Pump 3000
    Pump 1500
}
finally {
    if ($stream -ne $null) { try { $stream.Close() } catch { } }
    try { $client.Close() } catch { }
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }
}

$raw = $sb.ToString()
[System.IO.File]::WriteAllText($logPath, $raw, $latin1)
$vis = $raw.Replace("`r", '<CR>')
[System.IO.File]::WriteAllText($visPath, $vis, [System.Text.Encoding]::ASCII)

Write-Host ''
Write-Host '--- echo accounting ---' -ForegroundColor Cyan
foreach ($k in @('MARKER-A', 'MARKER-B', 'MARKER-C', 'print(4242)', 'a(b)c[1]{2}')) {
    $c = ([regex]::Matches($raw, [regex]::Escape($k))).Count
    Write-Host ("  {0,-12} occurrences={1}" -f $k, $c)
}
Write-Host ("  readline prompt occurrences=" + ([regex]::Matches($raw, '>>>')).Count)
Write-Host ''
Write-Host ("raw     : " + $logPath)
Write-Host ("visible : " + $visPath)
Write-Host '--- tail (visible, last 3000 chars) ---' -ForegroundColor Cyan
if ($vis.Length -gt 3000) { Write-Host $vis.Substring($vis.Length - 3000) } else { Write-Host $vis }
