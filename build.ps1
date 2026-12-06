#Requires -Version 5.1
<#
  Banix main build script.

  Usage:
      powershell -ExecutionPolicy Bypass -File build.ps1
      powershell -ExecutionPolicy Bypass -File build.ps1 shell        # interactive VM: disk + net + prompt
      powershell -ExecutionPolicy Bypass -File build.ps1 fs -Interactive
      powershell -ExecutionPolicy Bypass -File build.ps1 -NoImage       # ELF only, no image
      powershell -ExecutionPolicy Bypass -File build.ps1 -Clean         # also wipe build\
      powershell -ExecutionPolicy Bypass -File build.ps1 -Cmdline "banix.selftest=none"

  Pipeline: preflight -> compile -> link -> verify ELF -> assemble ESP -> build+self-check
            banix.img -> copy OVMF

  Two deliberate design rules, both learned the hard way on this project:

  1. Paths handed to GNU tools (gcc/ld/nm/readelf) always use forward slashes.
     PowerShell does not treat "\" as an escape character, so backslashes work too,
     but forward slashes are equally safe under bash/MSYS and avoid mixing two
     separators inside one command line.

  2. Never let native stderr flow back into PowerShell. In PowerShell 5.1 redirected
     native stderr becomes an ErrorRecord, and inside this sandbox that can BLOCK the
     pipe once stderr output grows (e.g. gcc printing a screenful of errors) - which
     shows up as the build "hanging" instead of failing. This project really did hang
     that way once. Start-Process -RedirectStandard* is also refused here ("Access is
     denied"). So run-style calls are never redirected: compiler diagnostics go
     straight to the console and only the exit code decides success.
     readelf/nm (where we need the output) capture stdout only, never "2>&1".

  This file is intentionally pure ASCII and deliberately has NO BOM: pure ASCII parses
  correctly under any host code page, whereas non-ASCII text can be mangled or break
  the parser outright.

  .SYNOPSIS
  Build the Banix kernel, the user programs, the ESP tree and the bootable image.

  .PARAMETER Tag
  Put every artifact under build\<Tag>\ (so build\<Tag>\banix.img). Default: build\.
  Lets a build run while a VM is booting another image, and keeps trace builds apart.

  .PARAMETER Selftest
  Shorthand for -Cmdline "banix.selftest=<name>". Selectable names, read out of the
  mode dispatch in src\kernel\selftest.c:
    none fault-div0 fault-pf preempt-off yield-on sched signals uaccess abi user
    vfs exec shell fault demand fork linux linuxdyn
  An empty or unknown name runs the full "all" chain inside the kernel. These names
  appear only inside "all" and have no individual selector:
    pmm heap paging sync kthread ctx-switch preempt clone waitq sched-leak

  .PARAMETER Hardened
  Compile the kernel with -Werror -Wshadow -Wpointer-arith -Wcast-align -Wundef
  -Wredundant-decls. Implies -NoImage (a warning-clean build is the deliverable).

  .PARAMETER DryRun
  Print the resolved directories, cmdline and toggles, then exit without compiling.

  .PARAMETER NoImage
  Compile and link the ELF only; skip the ESP tree, the image and the OVMF copies.

  .PARAMETER Net
  Attach a QEMU user-mode NIC (virtio-net). Needed by tools\net-selftest.ps1,
  tools\linuxnet-selftest.ps1 and anything in the guest that talks to the
  outside world. The guest gets 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3
  (no DHCP). Implied by the "shell" verb.

  .PARAMETER NoRootfs
  Do not ship build\rootfs.img (produced by tools\rootfs\build_rootfs.ps1) as an extra
  Limine module.  When build\rootfs.img does not exist this switch changes nothing:
  the default build is byte-identical to a build without the rootfs toolchain.

  .PARAMETER Clean
  Remove known build OUTPUT under the build directory while preserving the evidence
  base (build\gate\*, build\*-it\, build\scratch-*\).

  .NOTES
  CONCURRENCY RULE (2026-10): every owner runs builds with -Tag <own-name>, e.g.
  "-Tag mm-paging". build\obj and build\esp are shared output roots: two untagged
  builds deleting each other's object tree produced at least three phantom failures
  ("can't create build\obj\vfs\file.o", and a stale .o reporting an undeclared
  identifier). A tagged build gets its own obj/esp/image, so parallel owners cannot
  collide. The final acceptance image is built serially by the Lead, untagged.
  ACCEPTANCE RULE: a boot-test expectation must be a full LINE PREFIX, e.g.
  "-Expect '[linux] spawn(/bin/ldsoecho) rc='". Bare keywords are forbidden: one like
  "ldsoecho" appears in early boot output, so it matches at once -> false PASS, and the VM
  is killed before the case under test even runs.
  RUNNER STABILITY (known): the boot runner can stop on the Limine menu (~2 KB of serial
  output) and then succeeds on a plain retry. Timeout / stuck menu = FAIL + retry once;
  never treat it as a pass.

  LESSON (same incident): when another writer may be active, "the file I created"
  is NOT "the file I am deleting" -- re-check size/hash immediately before removing
  a generated artifact.

  .EXAMPLE
  powershell -ExecutionPolicy Bypass -File build.ps1 -Tag smoke -NoImage
  powershell -ExecutionPolicy Bypass -File build.ps1 -Selftest linuxdyn
  powershell -ExecutionPolicy Bypass -File build.ps1 -Hardened
#>
[CmdletBinding()]
param(
    # Positional verb -- so the everyday loop is one word:
    #   build.ps1            plain build (byte-identical to before this parameter existed)
    #   build.ps1 run        build, then boot the image headless and print the filtered log
    #   build.ps1 fs         same, but attach -Disk (default build\rootfs.img) as the 2nd
    #                        IDE drive -- that is what running /usr/bin/python3 needs, the
    #                        kernel mounts /usr /lib /lib64 /etc from that disk.
    #   build.ps1 run -Interactive    serial console in THIS terminal (quit: Ctrl-A then X)
    #   build.ps1 run -TimeoutSec 90
    #   build.ps1 shell      ONE command: build + disk + NIC + interactive prompt.
    #                        (same as: -Interactive -Net -Selftest user with the
    #                         user programs built -DBANIX_INTERACTIVE_SHELL)
    [Parameter(Position = 0)][string]$Command = '',
    [switch]$Interactive,
    # Attach a QEMU user-mode NIC (virtio-net).  Required for network selftests and
    # for anything in the guest that talks to the outside world.
    [switch]$Net,
    # QEMU CPU count (-smp). 1 = single core (default). >1 is what the directed
    # `banix.selftest=smp` mode verifies: APs must come online.
    [int]$Smp = 1,
    [int]$TimeoutSec = 60,
    [string]$Disk = '',
    [switch]$Clean,
    [switch]$NoImage,
    [switch]$NoUser,
    [string]$QemuShare = 'D:\qemu\share',
    # Override the cmdline: line in the ESP copies of limine.conf (ESP only, never the repo copy)
    [string]$Cmdline = '',
    # W4-1: put every artifact under build\<Tag>\ (image, esp, obj, OVMF). Default: build\.
    [string]$Tag = '',
    # W4-5: shorthand for -Cmdline "banix.selftest=<name>"; see the help block for names.
    [string]$Selftest = '',
    # W4-6: compile everything with a hardened warning set (-Werror ...); never images.
    [switch]$Hardened,
    # P0: skip the optional boot/rootfs.img module (see the rootfs wiring below).
    # Only matters when build\rootfs.img exists; the default path is unchanged.
    [switch]$NoRootfs,
    # Explicit ESP/FAT image size in MiB (0 = let the capacity block below decide).
    # The derivation itself lives in ONE place: the "Build the image" block further
    # down (keyed on whether the optional rootfs module is shipped).
    [int]$ImageSizeMiB = 0,
    # Print the resolved paths/command line and exit before compiling (self-test hook).
    [switch]$DryRun
)

Set-StrictMode -Version Latest

# W4-6: collected compile failures. Non-hardened builds leave this empty and still
# fail fast; -Hardened fills it so one run reports EVERY failing translation unit.
$script:hardFailures = @()

# Decode native tool output as UTF-8 so any non-ASCII tool message stays readable.
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$Root = $PSScriptRoot
if (-not $Root) { $Root = (Get-Location).Path }

# ---------------------------------------------------------------------------
# Verb "shell": ONE command -> build + rootfs disk + NIC + interactive serial
# console + the native shell prompt.
#
# This exists because the old default was actively misleading: "build.ps1 fs
# -Interactive" only wires QEMU's serial to the terminal, it does NOT start a
# shell in the guest (the default cmdline runs the full selftest chain and then
# exits).  People reasonably read "-Interactive" as "I get a prompt".
#
#   powershell -ExecutionPolicy Bypass -File build.ps1 shell
#
# equals: -Interactive -Net -Selftest user + user program built with
# -DBANIX_INTERACTIVE_SHELL.  Everything is still overridable; explicit
# parameters win over these defaults where it makes sense.
# ---------------------------------------------------------------------------
if ($Command -ieq 'shell') {
    $Net         = $true
    $Interactive  = $true
    if (-not $Selftest) { $Selftest = 'user' }

    $diag = @()
    if ($env:BANIX_DIAG) {
        $diag = @($env:BANIX_DIAG -split '[,;\s]+' | Where-Object { $_ })
    }
    if ($diag -notcontains 'BANIX_INTERACTIVE_SHELL') { $diag += 'BANIX_INTERACTIVE_SHELL' }
    $env:BANIX_DIAG = ($diag -join ',')

    # The shell expects the disk; fail when it is missing instead of booting a
    # prompt with no /usr/bin and then explaining "not found" again.
    if (-not $Disk) { $Disk = Join-Path $Root 'build\rootfs.img' }
    if (-not (Test-Path -LiteralPath $Disk)) {
        Write-Host ("shell verb: {0} not found -- run tools\rootfs\build_rootfs.ps1 once" -f $Disk) -ForegroundColor Red
        exit 2
    }
}

$BUILD = Join-Path $Root 'build'

# ---------------------------------------------------------------------------
# W4-1: -Tag <name> => every artifact lands under build\<name>\ instead of build\.
#
# Backward compatible BY CONSTRUCTION: with no -Tag, $BUILD keeps its historical
# build\ value, so every downstream "Join-Path $BUILD ..." (obj/, esp/, banix.elf,
# banix.map, user/, initramfs.img, ext2.img, banix.img, OVMF_*.fd) is unchanged.
# Rationale: without this, a running QEMU holds build\banix.img open, so "build while
# a VM runs" was impossible and a trace build overwrote the image under test.
# ---------------------------------------------------------------------------
$BUILD_ROOT = $BUILD
if ($Tag) {
    $BUILD = Join-Path $BUILD $Tag
    if (-not (Test-Path $BUILD)) { New-Item -ItemType Directory -Force -Path $BUILD | Out-Null }
}

# ---------------------------------------------------------------------------
# W4-2: point TMP/TEMP at a directory we know is writable (created if missing).
#
# Without this, gcc dies with "Cannot create temporary file ... Permission denied"
# whenever the inherited TMP is read-only -- which is exactly what happens in this
# project's sandbox. Tagged builds get their own temp dir so parallel tags cannot
# collide. This is the ONLY path here that intentionally differs from the historical
# behaviour, and it is a pure environment tweak (no artifact path changes).
# ---------------------------------------------------------------------------
$TMPDIR = Join-Path $BUILD '_tmp'
if (-not (Test-Path $TMPDIR)) { New-Item -ItemType Directory -Force -Path $TMPDIR | Out-Null }
$env:TMP  = $TMPDIR
$env:TEMP = $TMPDIR

# W4-5: -Selftest <name> is exactly -Cmdline "banix.selftest=<name>".
if ($Selftest) { $Cmdline = 'banix.selftest=' + $Selftest }

# ---------------------------------------------------------------------------
# ESP / FAT image capacity (P0 follow-up): the size used to be a hard-coded 64 MiB,
# which silently stopped being enough the moment build\rootfs.img (256 MiB) became a
# module -- mkimage.py then failed with "not enough space in the image, 524288 clusters
# needed". A fixed constant cannot track the payload, so it is derived here.
#
#   size = max(64 MiB, ceil((payload + 16 MiB slack) / 1 MiB))
#
# payload = the bytes mkimage.py actually writes into the ESP (BOOTX64.EFI, the two
# limine.conf copies, banix.elf, the user .elf modules, initramfs.img, ext2.img, and
# rootfs.img when it is shipped). Slack covers FAT/FAT32 metadata, directory entries,
# LFN copies and cluster alignment.
#
# HARD REQUIREMENT (kept): with no build\rootfs.img the derived size is exactly 64 MiB,
# so "--size-mb" is not passed and the mkimage command line is unchanged; a default
# build stays byte-identical to the pre-change one.
# ---------------------------------------------------------------------------
# -DryRun: report the resolved configuration and stop before compiling/linking/imaging.
if ($DryRun) {
    Write-Host 'DRY_RUN: yes'
    Write-Host ("  BuildRoot : {0}" -f $BUILD_ROOT)
    Write-Host ("  BuildDir  : {0}" -f $BUILD)
    Write-Host ("  TMP/TEMP  : {0}" -f $TMPDIR)
    Write-Host ("  ESP       : {0}" -f (Join-Path $BUILD 'esp'))
    Write-Host ("  OBJROOT   : {0}" -f (Join-Path $BUILD 'obj'))
    Write-Host ("  ELF       : {0}" -f (Join-Path $BUILD 'banix.elf'))
    Write-Host ("  Image     : {0}" -f (Join-Path $BUILD 'banix.img'))
    Write-Host ("  Cmdline   : {0}" -f $Cmdline)
    Write-Host ("  Tag       : {0}" -f $Tag)
    Write-Host ("  Hardened  : {0}" -f $Hardened)
    Write-Host ("  NoImage   : {0}" -f $NoImage)
    Write-Host ("  Disk      : {0}" -f $(if ($Disk) { $Disk } else { '(none)' }))
    Write-Host ("  Net       : {0}" -f $Net)
    Write-Host ("  Smp       : {0}" -f $Smp)
    Write-Host ("  Interactive: {0}" -f $Interactive)
    Write-Host ("  Verb      : {0}" -f $(if ($Command) { $Command } else { '(build only)' }))
    Write-Host 'RESULT: PASS'
    exit 0
}
# NAMING WARNING: PowerShell variable names are case-INsensitive. Use $OBJROOT (base dir,
# assigned once) and $objParentDir (per-file parent) - genuinely different names.
# Earlier this was $OBJDIR / $objDir, which are THE SAME variable, so the object directory
# gained one extra level per compiled file: build\obj\acpi\arch\x86_64\arch\x86_64\...
# Linking still succeeded by luck, but anything that looks for .o files at a predictable
# path (e.g. an nm gate, incremental builds) silently stops working.
$OBJROOT = Join-Path $BUILD 'obj'
$ESP     = Join-Path $BUILD 'esp'
$INC     = Join-Path $Root 'include'

$step = 0
function Report([string]$msg) {
    $script:step++
    Write-Host ("[{0,2}] {1}" -f $script:step, $msg) -ForegroundColor Cyan
}
function Fail([string]$msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }

# ---------------------------------------------------------------------------
# Native process helpers
# ---------------------------------------------------------------------------
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$What = 'command'
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $Exe @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        Fail ("{0} failed (exit {1}). The tool output above is the reason." -f $What, $code)
    }
}

function Invoke-Capture {
    param(
        [Parameter(Mandatory)][string]$Exe,
        [string[]]$Arguments = @(),
        [string]$What = 'command'
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = & $Exe @Arguments
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prev
    }
    if ($code -ne 0) {
        Fail ("{0} failed (exit {1})" -f $What, $code)
    }
    if ($null -eq $out) { return '' }
    return ((@($out) | ForEach-Object { "$_" }) -join "`n")
}

function Test-BytePattern {
    param([byte[]]$Haystack, [byte[]]$Needle)
    if ($Needle.Length -eq 0 -or $Haystack.Length -lt $Needle.Length) { return $false }
    $limit = $Haystack.Length - $Needle.Length
    for ($i = 0; $i -le $limit; $i++) {
        if ($Haystack[$i] -ne $Needle[0]) { continue }
        $ok = $true
        for ($j = 1; $j -lt $Needle.Length; $j++) {
            if ($Haystack[$i + $j] -ne $Needle[$j]) { $ok = $false; break }
        }
        if ($ok) { return $true }
    }
    return $false
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------
Report 'preflight: toolchain and required files'

$BIN = Join-Path $Root 'x86_elf_windows\bin'
$CC      = Join-Path $BIN 'x86_64-elf-gcc.exe'
$CXX     = Join-Path $BIN 'x86_64-elf-g++.exe'
$LD      = Join-Path $BIN 'x86_64-elf-ld.exe'
$NM      = Join-Path $BIN 'x86_64-elf-nm.exe'
$READELF = Join-Path $BIN 'x86_64-elf-readelf.exe'

foreach ($t in @($CC, $CXX, $LD, $NM, $READELF)) {
    if (-not (Test-Path $t)) { Fail "toolchain component missing: $t" }
}

$pythonCmd = Get-Command python -ErrorAction SilentlyContinue
if (-not $pythonCmd) { Fail 'python not found; make sure it is on PATH' }
$PYTHON = $pythonCmd.Source

foreach ($f in @(
    (Join-Path $Root 'linker.ld'),
    (Join-Path $Root 'limine.conf'),
    (Join-Path $INC  'limine\limine.h'),
    (Join-Path $Root 'limine-binary\BOOTX64.EFI'),
    (Join-Path $Root 'tools\mkimage.py')
)) {
    if (-not (Test-Path $f)) { Fail "required file missing: $f" }
}

# Protocol header check: a wrong magic constant makes the bootloader silently ignore
# requests, so gate on content-addressed size here as a first line of defence.
$hdr = Join-Path $INC 'limine\limine.h'
if ((Get-Item $hdr).Length -ne 17709) {
    Fail ("include\limine\limine.h is {0} bytes, expected 17709. Re-vendor it per third_party\limine.md." -f (Get-Item $hdr).Length)
}

Write-Host ("      toolchain: $BIN")
Write-Host ("      python   : $PYTHON")

# ---------------------------------------------------------------------------
# Directory preparation
# ---------------------------------------------------------------------------
if ($Clean -and (Test-Path $BUILD)) {
    # ---------------------------------------------------------------
    # -Clean must NOT destroy the evidence base.
    #
    # `build/` is not only build output in this project: it also holds
    #   - build\gate\        the acceptance evidence (tree fingerprints, per-file
    #                        manifests, archived rounds, the pre-registration file)
    #   - build\*-it\        the host-side harnesses (real source + their runners)
    #   - build\scratch-*\   the per-subsystem host tests
    # A blanket Remove-Item of build\ silently invalidates every "reproducible"
    # claim in the phase reports -- and it already ate one harness once. So -Clean
    # removes known build OUTPUT and preserves those directories, and it reports
    # both lists so the user can see what survived.
    $preserveExact = @('gate', 'vfs-it', 'reap-it', 'spawn-it', 'uaccess-it',
                       'extable-it', 'fork-it', 'pf-it')
    $kept = @()
    foreach ($entry in (Get-ChildItem -LiteralPath $BUILD -Force)) {
        # `*-it` is a pattern, not just the list above: new harness directories are
        # created every phase, and a future one must not be eaten by -Clean either.
        $keep = ($preserveExact -contains $entry.Name) `
                -or ($entry.Name -like 'scratch-*') `
                -or ($entry.Name -like '*-it')
        if ($keep) { $kept += $entry.Name; continue }
        try { Remove-Item -LiteralPath $entry.FullName -Recurse -Force -ErrorAction Stop }
        catch { Fail ("-Clean could not remove {0}: {1} -- refusing to leave a half-cleaned build tree (stale objects make builds lie)" -f $entry.Name, $_.Exception.Message) }
    }
    if ($kept.Count -gt 0) {
        Write-Host ("      -Clean kept (evidence/harness, NOT build output): {0}" `
                    -f ($kept -join ', ')) -ForegroundColor Yellow
    }
}
# The kernel is tiny, so always rebuild fully: predictable behaviour beats speed here.
#
# ---------------------------------------------------------------------------
# Stale-object cleanup MUST NOT fail silently.
#
# Measured twice on this project: if Remove-Item throws (object still open, an indexer
# or AV holding it, an ACL hiccup) the OLD .o survives, "always rebuild fully" becomes
# a lie, and the next link dies with an error that points at the WRONG file (real case:
# a stale ext2.o reported "BLOCKDEV_SECTOR_SIZE undeclared" while ext2.c was fine; a
# plain rebuild "fixed" it -- i.e. the build had been lying). So: retry a few times,
# and if it still cannot be removed, ABORT loudly. Never continue on stale objects.
# ---------------------------------------------------------------------------
function Remove-StaleDir([string]$Path) {
    if (-not (Test-Path $Path)) { return }
    for ($attempt = 1; $attempt -le 5; $attempt++) {
        try {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
            return
        } catch {
            if ($attempt -eq 5) {
                Fail ("cannot remove stale build directory {0}: {1} -- refusing to continue; a stale object would make this build lie" -f $Path, $_.Exception.Message)
            }
            Start-Sleep -Milliseconds 300
        }
    }
}
foreach ($d in @($OBJROOT, $ESP)) { Remove-StaleDir $d }

# Recreate the two output roots we just removed. The compile loop also creates every
# per-file parent directory (build\obj\<subdir>), but that must not be the only thing
# standing between us and a working build: gcc cannot create the .o itself, so a
# missing build\obj\vfs\ aborts the build with
#     Fatal error: can't create .../build/obj/vfs/file.o: No such file or directory
# Doing it here is idempotent and cheap, and it also covers the ESP tree.
# Concurrency lesson (recorded after a real incident): with another writer active,
# "the file I created" is not "the file I am deleting" -- check size/hash right
# before removing a generated artifact (a synthetic 96 MiB rootfs.img had been
# replaced by the real 256 MiB one, and the delete removed the real one).
foreach ($d in @($OBJROOT, $ESP)) { New-Item -ItemType Directory -Force -Path $d | Out-Null }
foreach ($d in @($BUILD, $OBJROOT, $ESP)) {
    New-Item -ItemType Directory -Force -Path $d | Out-Null
}

# ---------------------------------------------------------------------------
# Compile flags
# ---------------------------------------------------------------------------
$INC_FWD  = $INC  -replace '\\', '/'
$ROOT_FWD = $Root -replace '\\', '/'

# -ffile-prefix-map turns __FILE__ into src/kernel/xxx.c instead of a full absolute path;
# otherwise the "at <file>:<line>" part of panic output is unreadable.
$KFLAGS = @(
    '-std=c11'
    '-ffreestanding'
    '-fno-builtin'
    '-fno-stack-protector'
    '-fno-stack-check'
    # Keep the frame pointer: the crash dump walks the RBP chain, which requires rbp to be
    # a real frame pointer. -O2 drops it by default, which breaks the backtrace right at
    # panic_at - exactly where the call chain matters most.
    # (crash-dump also added an optimize attribute on panic_at/crashdump_dump; this is the
    #  global backstop.)
    '-fno-omit-frame-pointer'
    '-fno-lto'
    '-fno-pic'
    '-fno-pie'
    '-fno-plt'
    '-m64'
    '-march=x86-64'
    '-mno-red-zone'
    '-mcmodel=kernel'
    '-mgeneral-regs-only'
    '-mno-mmx'
    '-mno-sse'
    '-mno-sse2'
    '-mno-80387'
    '-O2'
    '-Wall'
    '-Wextra'
    '-Wno-unused-parameter'
    '-g'
    "-I$INC_FWD"
    "-I$INC_FWD/limine"
    "-ffile-prefix-map=$ROOT_FWD/="
)
$CXXFLAGS = $KFLAGS + @(
    '-std=c++20'
    '-fno-exceptions'
    '-fno-rtti'
    '-fno-threadsafe-statics'
)
$ASFLAGS = @('-x', 'assembler-with-cpp', '-c', '-m64', "-I$INC_FWD")

# ---------------------------------------------------------------------------
# W4-6: -Hardened => the kernel compiles with -Werror plus a wider warning set,
# and no image is produced. Motivated by a real miss in this session: three headers
# each redefined the same Linux errno macros, which is invisible without -Werror
# (every owner had been hand-assembling their own flags, so nobody saw it).
# ---------------------------------------------------------------------------
if ($Hardened) {
    $KFLAGS += @('-Werror', '-Wshadow', '-Wpointer-arith', '-Wcast-align',
                 '-Wundef', '-Wredundant-decls')
    $CXXFLAGS = $KFLAGS + @(
        '-std=c++20'
        '-fno-exceptions'
        '-fno-rtti'
        '-fno-threadsafe-statics'
    )
    $NoImage = $true
}

# ---------------------------------------------------------------------------
# Generic DIAGNOSTIC define hook (phase 7)
# ---------------------------------------------------------------------------
# Usage:   $env:BANIX_DIAG = 'SCHED_FIRSTRUN_TRACE,EXEC_STAGE_TRACE,TRAMP_TRACE'
# Each name is added to BOTH the kernel and the user flags as -D<name>.
#
# Why a diagnostic build is a SEPARATE mode and must never be used for acceptance:
# the markers it prints go to the serial console, which is exactly what the phase
# scenarios assert on. A green table from a traced build therefore does NOT mean what
# the untraced table means. Keep traced runs in their own output directory, and say
# "DIAGNOSTIC build" in the report. (Phase 7 already got bitten by the general form of
# this: an artifact whose meaning changed while the table still looked green.)
if ($env:BANIX_DIAG) {
    foreach ($d in ($env:BANIX_DIAG -split '[,;\s]+' | Where-Object { $_ })) {
        $KFLAGS  += "-D$d"
        $ASFLAGS += "-D$d"
    }
    Write-Host ("      DIAGNOSTIC build: kernel/user -D{0}" -f ($env:BANIX_DIAG -replace '[,;\s]+', ' -D')) -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Compile
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# Gate: no "-BANIX_*" in code
# ---------------------------------------------------------------------------
# The BANIX_E* macros ARE already negative (BANIX_EAGAIN == -3). So
# `return -BANIX_EAGAIN;` returns +3, and every caller that tests `rc >= 0`
# (fd.c does exactly that for the console character) then treats the error as a
# character or a length. Three different people hit this in three different files
# -- bootinfo (5 occurrences in console_in.c / serial_rx.c), mm-pmm and sync-core
# -- so "be careful next time" is not the answer; making it impossible is.
#
# Comments are deliberately allowed: several headers document the trap on purpose
# (vfs.h, sched.h, signal.h all say "do not write -BANIX_ENOENT"). Only code counts.
#
# String literals are DELIBERATELY NOT exempt: help text and diagnostics that print
# "-BANIX_EPIPE" teach exactly the wrong notation to the next reader, and wrong
# documentation is what produced the original five polarity bugs (console.h /
# serial.h shipped a comment showing the wrong form). If this gate ever blocks a
# string, fix the string -- do not add a string exemption here.
Report 'scanning for -BANIX_* polarity bugs'

$polarityOffenders = @()
foreach ($scanRoot in @((Join-Path $Root 'src'), (Join-Path $Root 'user'), (Join-Path $Root 'include'))) {
    if (-not (Test-Path -LiteralPath $scanRoot)) { continue }
    foreach ($f in (Get-ChildItem -LiteralPath $scanRoot -Recurse -File -Include *.c, *.h, *.S)) {
        $lineNo = 0
        foreach ($line in [System.IO.File]::ReadAllLines($f.FullName)) {
            $lineNo++
            $t = $line.Trim()
            # whole-line comments (including block-comment continuation lines)
            if ($t.StartsWith('/*') -or $t.StartsWith('*') -or $t.StartsWith('//')) { continue }
            # strip a trailing /* ... */ and a trailing // ...
            # NOTE: also strip an UNTERMINATED "/* ..." to end of line -- several
            # #define lines end with a comment that only closes on the NEXT line, and
            # without this the gate reports comments (it over-reported 2 of 7 on its
            # first run, which would send someone off to "fix" documentation).
            $code = ($t -replace '/\*.*?\*/', '') -replace '/\*.*$', ''
            $code = $code -replace '//.*$', ''
            if ($code -match '-\s*BANIX_') {
                $rel = $f.FullName.Substring($Root.Length).TrimStart('\')
                $polarityOffenders += ("{0}:{1}: {2}" -f $rel, $lineNo, $t)
            }
        }
    }
}
if ($polarityOffenders.Count -gt 0) {
    Write-Host '      BANIX_E* macros are ALREADY negative, so "-BANIX_X" yields +N.' -ForegroundColor Red
    Write-Host '      Return the macro itself, e.g. `return BANIX_EAGAIN;`' -ForegroundColor Red
    foreach ($o in $polarityOffenders) { Write-Host "      $o" -ForegroundColor Red }
    Fail ("$($polarityOffenders.Count) occurrence(s) of -BANIX_* in code (comments are allowed)")
}
Write-Host '      none'

# ---------------------------------------------------------------------------
# W4-6: -Hardened wants the WHOLE failure list from a single run, not just the first
# file that trips -Werror (otherwise you re-run once per warning). Non-hardened builds
# keep the historical behaviour exactly: Invoke-Native stops at the first error.
# ---------------------------------------------------------------------------
function Invoke-KernelCompile([string]$Exe, [string[]]$Arguments, [string]$Label) {
    if (-not $Hardened) { Invoke-Native $Exe $Arguments $Label; return }

    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) {
        Write-Host ("      ! FAILED (exit {0}): {1}" -f $LASTEXITCODE, $Label) -ForegroundColor Red
        $script:hardFailures += $Label
    }
}

Report 'compiling kernel'

$srcRoot = Join-Path $Root 'src\kernel'
$sources = Get-ChildItem -Path $srcRoot -Recurse -File |
           Where-Object { $_.Extension -in @('.c', '.S', '.cpp', '.cc') } |
           Sort-Object FullName

if (-not $sources) { Fail 'no source files found under src\kernel' }

$objects = @()
foreach ($f in $sources) {
    $rel = $f.FullName.Substring($srcRoot.Length).TrimStart('\')
    $objFile = Join-Path $OBJROOT ([System.IO.Path]::ChangeExtension($rel, 'o'))
    $objParentDir = Split-Path $objFile -Parent

    # Guard: the object path must always stay inside build\obj. The variable mix-up
    # described above would otherwise make it drift deeper and deeper.
    if (-not $objFile.StartsWith($OBJROOT, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "object path escaped build\obj: $objFile"
    }
    if (-not (Test-Path $objParentDir)) { New-Item -ItemType Directory -Force -Path $objParentDir | Out-Null }

    $objFwd = $objFile -replace '\\', '/'
    $srcFwd = $f.FullName -replace '\\', '/'

    switch ($f.Extension) {
        '.c'   { Invoke-KernelCompile $CC  (@($KFLAGS)   + @('-c', $srcFwd, '-o', $objFwd)) "compile $rel" }
        '.cpp' { Invoke-KernelCompile $CXX (@($CXXFLAGS) + @('-c', $srcFwd, '-o', $objFwd)) "compile $rel" }
        '.cc'  { Invoke-KernelCompile $CXX (@($CXXFLAGS) + @('-c', $srcFwd, '-o', $objFwd)) "compile $rel" }
        '.S'   { Invoke-KernelCompile $CC  (@($ASFLAGS)  + @($srcFwd, '-o', $objFwd))      "assemble $rel" }
    }
    Write-Host ("      + {0}" -f $rel)
    $objects += $objFwd
}

if ($Hardened) {
    Write-Host ''
    if ($script:hardFailures.Count -gt 0) {
        Write-Host ("HARDENED: {0} translation unit(s) failed:" -f $script:hardFailures.Count) -ForegroundColor Red
        $script:hardFailures | ForEach-Object { Write-Host ("  - " + $_) -ForegroundColor Red }
        Write-Host 'HARDENED RESULT: FAIL'
        exit 1
    }
    Write-Host 'HARDENED RESULT: PASS (every translation unit is warning-clean)' -ForegroundColor Green
}

# ---------------------------------------------------------------------------
# Link
# ---------------------------------------------------------------------------
Report 'linking kernel'

$elf    = Join-Path $BUILD 'banix.elf'
$map    = Join-Path $BUILD 'banix.map'
$elfFwd = $elf -replace '\\', '/'
$mapFwd = $map -replace '\\', '/'

$ldArgs = @(
    '-nostdlib'
    '--no-undefined'
    '--build-id=none'
    '-z', 'max-page-size=0x1000'
    '-z', 'noexecstack'
    "-T$ROOT_FWD/linker.ld"
    "-Map=$mapFwd"
    '-o', $elfFwd
) + $objects

Invoke-Native $LD $ldArgs 'link kernel'
Write-Host ("      kernel ELF: $elf ({0:N0} bytes)" -f (Get-Item $elf).Length)

# ---------------------------------------------------------------------------
# ELF verification: fail here rather than hanging silently inside QEMU
# ---------------------------------------------------------------------------
Report 'verifying ELF'

$hdrOut = Invoke-Capture $READELF @('-h', $elfFwd) 'readelf -h'
if ($hdrOut -notmatch 'ELF64') { Fail "kernel is not ELF64`n$hdrOut" }
if ($hdrOut -notmatch 'EXEC')  { Fail "kernel is not an executable (EXEC)`n$hdrOut" }

$m = [regex]::Match($hdrOut, 'Entry point address:\s*(0x[0-9a-fA-F]+)')
if (-not $m.Success) { Fail "cannot read the entry address from readelf -h`n$hdrOut" }
$entry = [Convert]::ToUInt64($m.Groups[1].Value, 16)
if ($entry -lt 0xffffffff80000000) {
    Fail ("entry address 0x{0:x} is below 0xffffffff80000000. -mcmodel=kernel requires the kernel in the top 2 GiB." -f $entry)
}
Write-Host ("      entry _start = 0x{0:x}" -f $entry)

$progOut = Invoke-Capture $READELF @('-l', $elfFwd) 'readelf -l'
if ($progOut -notmatch '0xffffffff8[0-9a-f]{7}') {
    Fail "no PT_LOAD in the 0xffffffff8xxxxxxx range`n$progOut"
}

# Undefined symbols must be empty: under -nostdlib it is very easy to miss memset/memcpy.
$undef = Invoke-Capture $NM @('-u', $elfFwd) 'nm -u'
if ("$undef".Trim() -ne '') {
    Fail "kernel has undefined symbols (missing kstring.c implementations?)`n$undef"
}
Write-Host '      undefined symbols: none'

# .limine_requests must actually be present, markers and requests included.
$elfBytes = [System.IO.File]::ReadAllBytes($elf)
$markStart = [byte[]](0xAE,0xD1,0xE7,0x9D,0xB3,0xF4,0xB8,0xF6)  # 0xf6b8f4b39de7d1ae
$markEnd   = [byte[]](0x03,0x0D,0xB1,0x1B,0x53,0xE0,0xC0,0xAD)  # 0xadc0e0531bb10d03
$baseRev   = [byte[]](0xC8,0xA6,0x95,0x5C,0x2D,0x2B,0x56,0xF9)  # 0xf9562b2d5c95a6c8
if (-not (Test-BytePattern $elfBytes $markStart)) { Fail 'limine_requests_start marker not found in the image (did the linker script drop .limine_requests_start?)' }
if (-not (Test-BytePattern $elfBytes $markEnd))   { Fail 'limine_requests_end marker not found in the image' }
if (-not (Test-BytePattern $elfBytes $baseRev))   { Fail 'base revision marker not found in the image' }
Write-Host '      Limine request markers and base revision: all present'

# ---------------------------------------------------------------------------
# Build the user-space programs
# ---------------------------------------------------------------------------
# IMPORTANT: user programs must NOT inherit the kernel flags. -mcmodel=kernel would
# require the code to live in the top 2 GiB (user programs link at 0x400000),
# and -mno-red-zone would forbid things user code is allowed to do. So $UFLAGS is a
# completely separate set -- never "reuse the kernel flags and tweak a bit".
#
# ---------------------------------------------------------------------------
# WHY THE SSE SUPPRESSION BELOW IS *NOT* OPTIONAL (phase 7, cost: 5 red suites)
# ---------------------------------------------------------------------------
# An earlier version of this file reasoned: "user code is allowed to use the FPU, and
# -mno-sse* would cripple ordinary C", so $UFLAGS carried NO SSE flags at all.
# That reasoning asked the wrong question. The constraint is not "does user code WANT
# SSE", it is "can user code EXECUTE SSE at all" -- and today it cannot:
#
#   * the kernel never sets CR4.OSFXSR (bit 9) / CR4.OSXMMEXCPT (bit 10);
#   * the CPU then raises #UD for *any* SSE/MMX/x87 instruction, in any ring;
#   * so GCC was free to emit `movq %rax,%xmm0` inside the rewritten shell's command
#     resolver, and the very first Ring 3 program to reach that line died.
#
# One such instruction took out ALL FIVE acceptance suites, because every Ring 3 path
# ends up running the shell (init spawns it, and the kernel selftest spawns it too).
# Phase 6's shell happened not to trigger it; phase 7's rewrite did.
#
# The chosen fix is to compile user programs for the machine the kernel actually
# provides. The alternative -- enabling CR4.OSFXSR/OSXMMEXCPT and saving/restoring
# FXSAVE state per thread -- is a real feature, not a build-flag change, and is NOT
# done today. If someone implements it, these flags may be relaxed **together with**
# that work and with a test that runs FP in two threads.
#
# -mgeneral-regs-only is the strong form: it forbids xmm/ymm/x87 outright, which is
# exactly the contract (the kernel does not preserve them across a context switch).
Report 'building user programs'

$UFLAGS = @(
    '-std=c11'
    '-ffreestanding'
    '-fno-builtin'
    '-fno-stack-protector'
    '-fno-stack-check'
    # Keep the frame pointer: a user-mode crash dump is far more useful with it.
    '-fno-omit-frame-pointer'
    '-fno-lto'
    '-fno-pic'
    '-fno-pie'
    '-fno-plt'
    '-m64'
    '-march=x86-64'
    # --- See the long comment above "Report 'building user programs'". ---
    # The kernel never sets CR4.OSFXSR/OSXMMEXCPT, so ANY x87/MMX/SSE instruction is a
    # #UD in Ring 3. Without these, GCC emits SSE and the first user program to touch it
    # dies (phase 7: one `movq %rax,%xmm0` in the shell killed all five suites).
    '-mgeneral-regs-only'
    '-mno-mmx'
    '-mno-sse'
    '-mno-sse2'
    '-mno-80387'
    '-O2'
    '-Wall'
    '-Wextra'
    '-Wno-unused-parameter'
    '-g'
    "-I$INC_FWD"
)

# Optional diagnostic (phase 7): compile the shell with -DSH_TRACE_PIPE so the pipeline
# path writes one marker line per step to stderr (SHP/SHC ...). Off by default.
#
# Turn it on for a SINGLE diagnostic run only:   $env:BANIX_SH_TRACE = '1'
# Never leave it on for acceptance -- the extra stderr lines change the serial output
# that the phase scenarios assert on, so a green table from a traced build would not
# mean what the untraced one means. (Same family as "the artifact changed but the table
# still looks green", which this phase has already been bitten by more than once.)
if ($env:BANIX_SH_TRACE -eq '1') {
    $UFLAGS += '-DSH_TRACE_PIPE'
    Write-Host '      user flags: + -DSH_TRACE_PIPE (BANIX_SH_TRACE=1, DIAGNOSTIC build)' -ForegroundColor Yellow
}
# Same names as the kernel-side BANIX_DIAG hook above, applied to the USER flags.
if ($env:BANIX_DIAG) {
    foreach ($d in ($env:BANIX_DIAG -split '[,;\s]+' | Where-Object { $_ })) {
        $UFLAGS += "-D$d"
    }
}

$userRoot = Join-Path $Root 'user'
$userObjDir = Join-Path $BUILD 'user'
$userLinker = Join-Path $userRoot 'user.ld'

# Programs the bootloader loads directly as Limine modules (static ELF64).
$userElfModules = @(
    [pscustomobject]@{ Name = 'init';  Sources = @('init.c') }
)

# Programs packed into .bex and placed in the initramfs under /bin, where the shell
# reaches them through SYS_spawn. Phase 6 adds the shell itself here too.
# Programs whose sources have not landed yet are skipped with a warning (see below),
# so this list can name the full intended set while the work is still in flight.
$userBexPrograms = @(
    [pscustomobject]@{ Name = 'echo';     Sources = @('cmd/echo.c') },
    [pscustomobject]@{ Name = 'true';     Sources = @('cmd/true.c') },
    [pscustomobject]@{ Name = 'cat';      Sources = @('cmd/cat.c') },
    [pscustomobject]@{ Name = 'ls';       Sources = @('cmd/ls.c') },
    [pscustomobject]@{ Name = 'shell';    Sources = @('shell.c') },
    [pscustomobject]@{ Name = 'time_srv'; Sources = @('drv/time_srv.c') },
    [pscustomobject]@{ Name = 'uptime';   Sources = @('cmd/uptime.c') },
    [pscustomobject]@{ Name = 'ps';       Sources = @('cmd/ps.c') },
    [pscustomobject]@{ Name = 'linuxhello'; Sources = @('cmd/linuxhello.c') },
    # `pip` wrapper: /usr/bin/pip is a shebang script and the kernel does not
    # parse shebangs, so a .bex wrapper forwards to `python3 -m pip`.
    [pscustomobject]@{ Name = 'pip';     Sources = @('cmd/pip.c') },
    # Phase 7: the four commands that make pipelines assertable. `wc` gives an
    # exact number to compare against, `head` closes a pipe early (EPIPE path),
    # `grep` exercises the 0/1 exit-code split, `false` is the control for
    # `&&` / `||`. Sources that have not landed yet are skipped with a warning.
    [pscustomobject]@{ Name = 'wc';       Sources = @('cmd/wc.c') },
    [pscustomobject]@{ Name = 'head';     Sources = @('cmd/head.c') },
    [pscustomobject]@{ Name = 'grep';     Sources = @('cmd/grep.c') },
    [pscustomobject]@{ Name = 'false';    Sources = @('cmd/false.c') },
    # Phase 7's user-side acceptance fixture: the kernel selftest's demand / fork /
    # fault modes spawn it (see src/kernel/selftest.c). It is not a shell command;
    # it lives in /bin so SYS_spawn can reach it like any other program.
    [pscustomobject]@{ Name = 'p7test';   Sources = @('cmd/p7test.c') }
)

# One link pass over everything (the object files are shared between the two lists).
$userPrograms = @($userElfModules + $userBexPrograms)

if ($NoUser) {
    Write-Host '      skipped (-NoUser)' -ForegroundColor Yellow
} elseif (-not (Test-Path $userRoot)) {
    Write-Host '      user/ does not exist yet - skipping user build' -ForegroundColor Yellow
} elseif (-not (Test-Path $userLinker)) {
    Write-Host '      user/user.ld does not exist yet - skipping user build' -ForegroundColor Yellow
} else {
    New-Item -ItemType Directory -Force -Path $userObjDir | Out-Null

    # Compile every user source once; each program links the subset it needs.
    $userObjs = @{}
    $userSources = Get-ChildItem -Path $userRoot -Recurse -File |
                   Where-Object { $_.Extension -in @('.c', '.S') } |
                   Sort-Object FullName
    foreach ($f in $userSources) {
        $rel = $f.FullName.Substring($userRoot.Length).TrimStart('\')
        $o   = Join-Path $userObjDir (($rel -replace '[/\\]', '_') -replace '\.(c|S)$', '.o')
        $oFwd = $o -replace '\\', '/'
        $sFwd = $f.FullName -replace '\\', '/'
        if ($f.Extension -eq '.S') {
            Invoke-Native $CC (@('-x','assembler-with-cpp','-c','-m64',"-I$INC_FWD", $sFwd, '-o', $oFwd)) "assemble user/$rel"
        } else {
            Invoke-Native $CC (@($UFLAGS) + @('-c', $sFwd, '-o', $oFwd)) "compile user/$rel"
        }
        $userObjs[$rel] = $oFwd
        Write-Host ("      + user/{0}" -f $rel)
    }

    $startObj = $userObjs['lib\start.S']
    if (-not $startObj) { $startObj = $userObjs['lib/start.S'] }
    if (-not $startObj) { Fail 'user/lib/start.S is missing (every user program needs an entry point)' }

    # NOTE: this loop MUST iterate $userPrograms (both lists). It is the only place
    # that links user programs, and it is the only place the ET_EXEC / PT_INTERP /
    # user-range gates run. Iterating only $userBexPrograms left `init` permanently
    # UNLINKED: build\init.elf kept whatever an earlier build produced, and the ESP
    # copy step (Copy-Item preserves the source timestamp) shipped that stale binary.
    # The staleness was invisible while the stale binary happened to match the
    # current ABI; bumping the ABI immediately produced "abi_version mismatch:
    # got=4 expected=3" -> init exit(1) -> every `all` scenario failed too.
    foreach ($p in $userPrograms) {
        # Tolerate a program whose sources have not landed yet: during parallel
        # development several user programs appear at different times, and failing
        # the whole build because one of them is missing would block everyone else.
        # A missing program is reported and skipped, not fatal.
        $missing = @()
        foreach ($s in $p.Sources) {
            $key = $s -replace '/', '\'
            if (-not $userObjs.ContainsKey($key)) { $missing += $s }
        }
        if ($missing.Count -gt 0) {
            Write-Host ("      WARNING: {0} not built yet (missing: {1}) - skipping" -f $p.Name, ($missing -join ', ')) -ForegroundColor Yellow
            continue
        }

        $objs = @($startObj)
        foreach ($s in $p.Sources) {
            $key = $s -replace '/', '\'
            $objs += $userObjs[$key]
        }
        $out = Join-Path $BUILD ("{0}.elf" -f $p.Name)
        $outFwd = $out -replace '\\', '/'
        $ldArgs = @('-nostdlib','--no-undefined','-z','noexecstack',"-T$($userLinker -replace '\\','/')",'-o',$outFwd) + $objs
        Invoke-Native $LD $ldArgs "link user/$($p.Name)"

        # Sanity gate: the kernel's ELF loader REJECTS these, so catch them here with a
        # clear message instead of getting a puzzling -ENOEXEC inside QEMU.
        $uh = Invoke-Capture $READELF @('-h', $outFwd) "readelf -h $($p.Name)"
        if ($uh -notmatch 'EXEC') { Fail "user program $($p.Name) is not ET_EXEC (the phase 4 loader only accepts static ET_EXEC)" }
        $up = Invoke-Capture $READELF @('-l', $outFwd) "readelf -l $($p.Name)"
        if ($up -match 'INTERP')  { Fail "user program $($p.Name) has PT_INTERP (dynamic) - the phase 4 loader rejects it" }
        if ($up -match 'DYNAMIC') { Fail "user program $($p.Name) has PT_DYNAMIC - the phase 4 loader rejects it" }
        $um = [regex]::Match($uh, 'Entry point address:\s*(0x[0-9a-fA-F]+)')
        if ($um.Success) {
            $ue = [Convert]::ToUInt64($um.Groups[1].Value, 16)
            if ($ue -lt 0x400000 -or $ue -ge 0x0000800000000000) {
                Fail ("user program {0} entry 0x{1:x} is outside the user range - check user/user.ld" -f $p.Name, $ue)
            }
            Write-Host ("      user/{0}: ELF64 static, entry 0x{1:x}" -f $p.Name, $ue)
        } else {
            Fail "cannot read the entry point of user program $($p.Name)"
        }
    }

    # -----------------------------------------------------------------------
    # Pack the .bex programs
    # -----------------------------------------------------------------------
    # .bex is our own format (see include/banix/bex.h). The packer parses the ELF
    # program headers directly instead of using `objcopy -O binary`, so the segment
    # boundaries, permissions and bss size survive into the .bex header.
    foreach ($p in $userBexPrograms) {
        $src = Join-Path $BUILD ("{0}.elf" -f $p.Name)
        $dst = Join-Path $BUILD ("{0}.bex" -f $p.Name)
        if (-not (Test-Path $src)) {
            Write-Host ("      WARNING: {0}.elf missing - skipping .bex packaging" -f $p.Name) -ForegroundColor Yellow
            continue
        }
        Invoke-Native $PYTHON @((Join-Path $Root 'tools\bex_pack.py'),
                                '--in', ($src -replace '\\', '/'),
                                '--out', ($dst -replace '\\', '/')) "pack $($p.Name).bex"
    }
}

# ---------------------------------------------------------------------------
# Generate the filesystem images that travel as Limine modules
# ---------------------------------------------------------------------------
# initramfs: the rootfs archive (BANIXFS1) that the kernel unpacks into a tmpfs.
# ext2:      a small read-only ext2 image mounted at /mnt. It exists so the ext2
#            driver can be exercised WITHOUT a block device; both generators
#            re-parse their own output as a self-check (same idea as mkimage.py).
# Any .bex produced above is added to the initramfs under /bin, so phase 6's
# shell can load external commands straight from the rootfs.
Report 'generating filesystem images'

$initramfsImg = Join-Path $BUILD 'initramfs.img'
$ext2Img      = Join-Path $BUILD 'ext2.img'

if ($NoImage) {
    Write-Host '      skipped (-NoImage)' -ForegroundColor Yellow
} else {
    $addArgs = @()
    foreach ($p in $userBexPrograms) {
        $ubex = Join-Path $BUILD ("{0}.bex" -f $p.Name)
        if (Test-Path $ubex) { $addArgs += @('--add', ("{0}=bin/{1}.bex" -f $ubex, $p.Name)) }
    }
    # The shell smoke script: init spawns /bin/shell.bex with this as argv[1], so the
    # headless run can exercise the shell without keyboard input on the serial line.
    $smokeSh = Join-Path $Root 'tools\p6-shell-smoke.sh'
    if (Test-Path $smokeSh) {
        $addArgs += @('--add', ("{0}=bin/p6-smoke.sh" -f ($smokeSh -replace '\\', '/')))
    }
    # Phase 7 smoke script: exercises pipelines, ;/&&/||, $?, variables, quotes,
    # `<` redirection and PATH lookup. Kept separate from p6-smoke.sh so the phase 6
    # acceptance keeps testing exactly what it tested before (a changed script would
    # silently change what that gate means).
    $smokeP7 = Join-Path $Root 'tools\p7-shell-smoke.sh'
    if (Test-Path $smokeP7) {
        $addArgs += @('--add', ("{0}=bin/p7-smoke.sh" -f ($smokeP7 -replace '\\', '/')))
    }

    $mkArgs = @((Join-Path $Root 'tools\mkinitramfs.py'), '--out',
                ($initramfsImg -replace '\\', '/')) + $addArgs
    Invoke-Native $PYTHON $mkArgs 'build initramfs'
    Invoke-Native $PYTHON @((Join-Path $Root 'tools\mkext2.py'), '--out',
                            ($ext2Img -replace '\\', '/')) 'build ext2 test image'
}

# ---------------------------------------------------------------------------
# Assemble ESP
# ---------------------------------------------------------------------------
Report 'assembling ESP tree'

# Override the cmdline: line in the ESP copies of limine.conf.
#
# Three hard constraints (cmdline is a PER-ENTRY local option, not a global one):
#   1. only the two copies under build\esp are touched; the repo limine.conf is never modified;
#   2. only the line inside the /Banix entry block, and the original indentation is preserved;
#   3. if the block has no cmdline: line, insert one right after path:, using path:'s indentation.
# Both copies go through the same routine, so they stay byte-identical (mkimage.py asserts this).
function Set-EspCmdline {
    param([string]$Path, [string]$Value)

    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $nl  = if ($raw.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = [System.Collections.Generic.List[string]]@($raw -split "`r?`n")
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') {
        $lines.RemoveAt($lines.Count - 1)     # -split leaves one trailing empty element
    }

    # First entry header (a line starting with /) and its block end (next entry header)
    $entryStart = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*/') { $entryStart = $i; break }
    }
    if ($entryStart -lt 0) { Fail "$Path has no entry header (a line starting with /)" }
    $entryEnd = $lines.Count
    for ($i = $entryStart + 1; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*/') { $entryEnd = $i; break }
    }

    # 1) cmdline: already present in the block -> replace in place, keep indentation
    for ($i = $entryStart; $i -lt $entryEnd; $i++) {
        if ($lines[$i] -match '^(\s*)cmdline\s*:') {
            $lines[$i] = $Matches[1] + 'cmdline: ' + $Value
            [System.IO.File]::WriteAllText($Path, (($lines -join $nl) + $nl),
                                           (New-Object System.Text.UTF8Encoding($false)))
            return 'replaced'
        }
    }

    # 2) not present -> insert after path:, matching its indentation
    for ($i = $entryStart; $i -lt $entryEnd; $i++) {
        if ($lines[$i] -match '^(\s*)path\s*:') {
            $lines.Insert($i + 1, $Matches[1] + 'cmdline: ' + $Value)
            [System.IO.File]::WriteAllText($Path, (($lines -join $nl) + $nl),
                                           (New-Object System.Text.UTF8Encoding($false)))
            return 'inserted'
        }
    }
    Fail "$Path entry block has neither cmdline: nor path:, cannot insert"
    return 'failed'
}

# Add-EspModulePath: append one "module_path:" line to an ESP copy of limine.conf.
# The repo copy is never touched (same discipline as Set-EspCmdline above).  The line is
# inserted right after the LAST existing module_path: line, matching its indentation, so
# the module list stays in one place; if the value is already there the file is left
# alone (idempotent: build.ps1 may run repeatedly over the same ESP tree).
function Add-EspModulePath {
    param([string]$Path, [string]$Value)

    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    $nl  = if ($raw.Contains("`r`n")) { "`r`n" } else { "`n" }
    $lines = [System.Collections.Generic.List[string]]@($raw -split "`r?`n")
    if ($lines.Count -gt 0 -and $lines[$lines.Count - 1] -eq '') {
        $lines.RemoveAt($lines.Count - 1)
    }

    $lastModule = -1
    $indent     = '    '
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*module_path\s*:') {
            $lastModule = $i
            if ($lines[$i] -match '^(\s*)module_path') { $indent = $Matches[1] }
            if ($lines[$i] -match ('^\s*module_path\s*:\s*' + [regex]::Escape($Value) + '\s*$')) {
                return 'already present'
            }
        }
    }
    if ($lastModule -lt 0) { Fail "$Path has no module_path: line to insert after" }

    $lines.Insert($lastModule + 1, ($indent + 'module_path: ' + $Value))
    [System.IO.File]::WriteAllText($Path, (($lines -join $nl) + $nl),
                                   (New-Object System.Text.UTF8Encoding($false)))
    return 'inserted'
}

$bootDir = Join-Path $ESP 'EFI\BOOT'
$kernDir = Join-Path $ESP 'boot'
New-Item -ItemType Directory -Force -Path $bootDir, $kernDir | Out-Null

Copy-Item (Join-Path $Root 'limine-binary\BOOTX64.EFI') (Join-Path $bootDir 'BOOTX64.EFI') -Force
Copy-Item (Join-Path $Root 'limine.conf') (Join-Path $ESP   'limine.conf') -Force
Copy-Item (Join-Path $Root 'limine.conf') (Join-Path $bootDir 'limine.conf') -Force
Copy-Item $elf (Join-Path $kernDir 'banix.elf') -Force

# User programs that limine.conf loads as modules (only the ELF ones: the .bex
# programs travel inside the initramfs instead, not as separate modules).
# If one is missing we say so loudly rather than silently producing an image whose
# limine.conf references a file that is not there.
foreach ($p in $userElfModules) {
    $up = Join-Path $BUILD ("{0}.elf" -f $p.Name)
    if (Test-Path $up) {
        Copy-Item $up (Join-Path $kernDir ("{0}.elf" -f $p.Name)) -Force
        Write-Host ("      boot/{0}.elf   (module)" -f $p.Name)
    } else {
        Write-Host ("      WARNING: boot/{0}.elf was not built, but limine.conf lists it as a module" -f $p.Name) -ForegroundColor Yellow
    }
}

# The two filesystem images are modules too (limine.conf lists them), so the same
# "warn loudly if missing" rule applies.
foreach ($imgPair in @(@{ Src = $initramfsImg; Name = 'initramfs.img' },
                       @{ Src = $ext2Img;      Name = 'ext2.img' })) {
    if (Test-Path $imgPair.Src) {
        Copy-Item $imgPair.Src (Join-Path $kernDir $imgPair.Name) -Force
        Write-Host ("      boot/{0}   (module, {1:N0} bytes)" -f $imgPair.Name, (Get-Item $imgPair.Src).Length)
    } else {
        Write-Host ("      WARNING: boot/{0} was not generated, but limine.conf lists it as a module" -f $imgPair.Name) -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------------------
# Optional rootfs module (P0): tools\rootfs\build_rootfs.ps1 -> build\rootfs.img
# ---------------------------------------------------------------------------
# ADDITIVE, never a replacement: the two modules above keep their exact paths, so
# every existing mount/acceptance path (initramfs rootfs, /mnt ext2 fixture) is
# untouched.  When build\rootfs.img is ABSENT -- i.e. the rootfs toolchain has not
# been run, which is the state every build.ps1 user starts in -- this block prints
# nothing, copies nothing and adds no module_path line, so the ESP tree and the image
# are byte-identical to a build without this feature (the hard requirement).
# -NoRootfs skips it even when the file exists (and says so, since that is explicit).
# The repo limine.conf is never modified: only the two ESP copies get the extra
# module_path line (same rule as the cmdline override below).
$rootfsImg = Join-Path $BUILD 'rootfs.img'
$rootfsShipped = $false
if (Test-Path $rootfsImg) {
    # A Limine module is loaded WHOLE into RAM, so the file size IS the guest RAM cost
    # (measured usable RAM of the reference guest is ~457 MiB -- same budget
    # tools\rootfs\build_rootfs.ps1 asserts).  An image above that can never boot as a
    # module, and embedding it also blows up mkimage.py ("not enough space in the image").
    # Such an image is meant to travel as an ATA disk instead (tools\dev.ps1 fs,
    # tools\pyrun.ps1 -FsImg).  Skip it loudly rather than failing the whole build, so the
    # default build stays green once the rootfs toolchain has run.
    $rootfsMiB = [math]::Round((Get-Item $rootfsImg).Length / 1MB, 1)
    if ($NoRootfs) {
        Write-Host '      boot/rootfs.img skipped (-NoRootfs)' -ForegroundColor Yellow
    } elseif ($rootfsMiB -gt 457) {
        Write-Host ("      boot/rootfs.img skipped: {0:N1} MiB exceeds the 457 MiB module RAM budget" -f $rootfsMiB) -ForegroundColor Yellow
        Write-Host '        (attach it as an ATA disk instead: tools\dev.ps1 fs / tools\pyrun.ps1)' -ForegroundColor Yellow
    } else {
        Copy-Item $rootfsImg (Join-Path $kernDir 'rootfs.img') -Force
        Write-Host ("      boot/rootfs.img   (extra module, {0:N0} bytes)" -f (Get-Item $rootfsImg).Length)
        foreach ($c in @((Join-Path $ESP 'limine.conf'), (Join-Path $bootDir 'limine.conf'))) {
            $how = Add-EspModulePath -Path $c -Value 'boot():/boot/rootfs.img'
            Write-Host ("      module_path boot():/boot/rootfs.img  ({0})" -f $how)
        }
        $rootfsShipped = $true
    }
}

if ($Cmdline) {    foreach ($c in @((Join-Path $ESP 'limine.conf'), (Join-Path $bootDir 'limine.conf'))) {
        $how = Set-EspCmdline -Path $c -Value $Cmdline
        Write-Host ("      cmdline {0}: {1}" -f $how, $Cmdline)
    }
}

Write-Host '      EFI/BOOT/BOOTX64.EFI'
Write-Host '      EFI/BOOT/limine.conf   (first EFI candidate)'
Write-Host '      limine.conf            (fallback, byte-identical to the above)'
Write-Host '      boot/banix.elf'

if ($NoImage) {
    Write-Host 'image generation skipped (-NoImage)' -ForegroundColor Yellow
    exit 0
}

# ---------------------------------------------------------------------------
# Build the image
# ---------------------------------------------------------------------------
Report 'building and self-checking banix.img'

$img    = Join-Path $BUILD 'banix.img'
$imgFwd = $img -replace '\\', '/'
$espFwd = $ESP -replace '\\', '/'

# Image size.  Default (no rootfs module) keeps mkimage.py's own default so the command
# line and the resulting image are exactly what they were before this feature existed.
# With the optional rootfs module the ESP tree is hundreds of MiB, which no longer fits
# that default (measured: "not enough space in the image, 524288 clusters needed"), so
# size the FAT image from the tree that is actually being written plus a 32 MiB margin
# for the two FATs and cluster alignment.
$mkImageArgs = @((Join-Path $Root 'tools\mkimage.py'), '--out', $imgFwd, '--esp', $espFwd)
if ($ImageSizeMiB -gt 0) {
    # Explicit override (explicit override, not the derived size): wins over the derived size below.
    # A value too small for the payload still fails loudly inside mkimage.py.
    $sizeMb = [int]$ImageSizeMiB
    $mkImageArgs += @('--size-mb', "$sizeMb")
    Write-Host ("      image size = {0} MiB (explicit -ImageSizeMiB)" -f $sizeMb)
} elseif ($rootfsShipped) {
    $espBytes = (Get-ChildItem -LiteralPath $ESP -Recurse -File | Measure-Object -Property Length -Sum).Sum
    if ($null -eq $espBytes) { $espBytes = 0 }
    $sizeMb  = [int][math]::Ceiling(($espBytes + 32MB) / 1MB)
    $mkImageArgs += @('--size-mb', "$sizeMb")
    Write-Host ("      image size: {0} MiB (ESP tree {1:N1} MiB + rootfs module)" -f $sizeMb, ($espBytes / 1MB))
}
Invoke-Native $PYTHON $mkImageArgs 'build and self-check image'


# ---------------------------------------------------------------------------
# OVMF firmware copies (read-only source; never write into D:\qemu\share)
# ---------------------------------------------------------------------------
$codeSrc = Join-Path $QemuShare 'edk2-x86_64-code.fd'
$varsSrc = Join-Path $QemuShare 'edk2-i386-vars.fd'
if ((Test-Path $codeSrc) -and (Test-Path $varsSrc)) {
    Copy-Item $codeSrc (Join-Path $BUILD 'OVMF_CODE.fd') -Force
    Copy-Item $varsSrc (Join-Path $BUILD 'OVMF_VARS.fd') -Force
} else {
    Write-Host "WARNING: OVMF firmware not found in $QemuShare; check the path before running QEMU" -ForegroundColor Yellow
}

Write-Host ''
Write-Host 'build finished' -ForegroundColor Green
Write-Host "  kernel ELF : $elf"
Write-Host "  link map   : $map"
Write-Host "  boot image : $img"
Write-Host ''
Write-Host 'acceptance : powershell -ExecutionPolicy Bypass -File tools\phase2-selftest.ps1' -ForegroundColor Yellow
Write-Host 'interactive: powershell -ExecutionPolicy Bypass -File build.ps1 run -Interactive' -ForegroundColor Yellow

# ---------------------------------------------------------------------------
# Positional verb: boot the image that was just built.
#
# Why it lives at the end of THIS script: everything it needs (BUILD dir, the image
# path, the OVMF copies) is already in scope here, and the freshness check needs the
# exact ELF this build just linked -- that is the whole point.
#
# A VM that ran is NOT a test that passed: if the serial log carries a red signature
# we exit non-zero.  (Same rule as tools\dev.ps1; a stale ESP and a "ran but failed"
# run are the two classic FALSE PASS sources on this project.)
# ---------------------------------------------------------------------------
if ($Command -ne '') {
    $verb = $Command.ToLower()
    if (($verb -ne 'run') -and ($verb -ne 'fs') -and ($verb -ne 'shell')) {
        Write-Host ("unknown verb: " + $Command + "   (use: run | fs | shell)") -ForegroundColor Red
        exit 2
    }
    if ((($verb -eq 'fs') -or ($verb -eq 'shell')) -and ($Disk -eq '')) {
        $Disk = Join-Path $Root 'build\rootfs.img'
    }

    $qemu   = 'D:\qemu\qemu-system-x86_64.exe'
    $codeFd = Join-Path $BUILD 'OVMF_CODE.fd'
    $varsFd = Join-Path $BUILD 'OVMF_VARS.fd'

    if (-not (Test-Path -LiteralPath $codeFd)) {
        Write-Host "cannot boot: $codeFd missing (that build used -NoImage)" -ForegroundColor Red
        exit 2
    }
    if ((Get-Item -LiteralPath $img).LastWriteTime -lt (Get-Item -LiteralPath $elf).LastWriteTime) {
        Write-Host 'REFUSING TO BOOT: banix.img is older than banix.elf (stale ESP)' -ForegroundColor Red
        exit 2
    }

    $qargs = @('-M', 'pc', '-m', '512', '-smp', "$Smp",
               '-drive', "if=pflash,format=raw,unit=0,file=$codeFd,readonly=on",
               '-drive', "if=pflash,format=raw,unit=1,file=$varsFd",
               '-drive', "file=$img,format=raw,if=ide,index=0",
               '-no-reboot', '-no-shutdown')
    if ($Disk -ne '') {
        if (-not (Test-Path -LiteralPath $Disk)) {
            Write-Host "cannot boot: disk image $Disk not found" -ForegroundColor Red
            exit 2
        }
        $qargs += @('-drive', "if=ide,index=1,file=$Disk,format=raw,media=disk")
    }

    # QEMU user-mode networking: guest 10.0.2.15/24, gw 10.0.2.2, dns 10.0.2.3.
    # Same device id/layout as tools\pyrun.ps1 -Net so both paths exercise the
    # identical virtio-net driver path.
    if ($Net) {
        $qargs += @('-netdev', 'user,id=n0', '-device', 'virtio-net-pci,netdev=n0')
    }

    $log = Join-Path $BUILD 'serial-run.log'

    if ($Interactive) {
        Write-Host 'booting interactively -- quit the VM with Ctrl-A then X' -ForegroundColor Yellow
        $qargs += @('-nographic')
        & $qemu @qargs
        exit 0
    }

    $qargs += @('-display', 'none', '-serial', "file:$log", '-monitor', 'none')
    Write-Host ("booting headless for $TimeoutSec s; serial -> $log") -ForegroundColor Yellow
    $proc = Start-Process -FilePath $qemu -ArgumentList $qargs -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds $TimeoutSec
    if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force }

    $text = Get-Content -LiteralPath $log -ErrorAction SilentlyContinue
    Write-Host '--- serial (filtered) ---' -ForegroundColor Cyan
    $text | Select-String -Pattern 'ext2root|linux\] spawn|selftest:|ALL PASSED|FAILED|panic|page fault|Python ' |
        ForEach-Object { Write-Host ('    ' + $_.Line) }
    Write-Host ("--- full log: " + $log)

    $red = $text | Select-String -Pattern 'selftest: FAILED|panic:|kernel-mode page fault|CRASH DUMP'
    if ($red) {
        Write-Host '--- RED SIGNATURE(S) IN LOG:' -ForegroundColor Red
        $red | ForEach-Object { Write-Host ('    ' + $_.Line) -ForegroundColor Red }
        exit 4
    }
}
exit 0
