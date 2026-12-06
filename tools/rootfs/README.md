# tools/rootfs -- Banix rootfs builder (ported from Banana_OS, MIT)

This directory builds a real Ubuntu userland image for Banix.  It is **pure
Python 3 (stdlib only)** and touches nothing in `src/`, `include/`,
`build.ps1` or the acceptance scripts -- it only produces files under
`tools/rootfs/` (plus the image `build/rootfs.img` when you ask for it).

## 0. Adding a package -- the one-file, one-command recipe

This is the whole workflow; nothing else has to be edited:

1. put the package name on its own line in `tools/rootfs/packages.txt`
   (dependencies are resolved for you, so list only what you want);
2. run

   ```
   powershell -ExecutionPolicy Bypass -File tools\rootfs\build_rootfs.ps1
   ```

3. the new binaries are now inside `build/rootfs.img`, and `build.ps1` picks that
   file up automatically the next time you build (it travels as the extra Limine
   module `boot/rootfs.img`; `-NoRootfs` skips it).  `tools/rootfs/fs_manifest.txt`
   is regenerated, so you can also just look there to confirm a file landed.

`build_rootfs.ps1` runs the same pipeline as the manual commands below, prints the
exact command line and exit code of every step, and asserts that
`rootfs/etc/ld.so.cache` is non-empty before making the image.

Measured on this tree (2026-10-05, python3 + bash + coreutils, 1284 files):

| quantity | value |
|---|---|
| `packages.txt` closure | 42 debs (13 MiB of `.deb`) |
| unpacked files | 1284 files + 44 links |
| ext2 payload actually used | 21060 blocks * 4096 = **82.3 MiB** |
| image file (default `-Size 256M`) | **256 MiB** |
| image file (`-Size 128M`, still fits this set) | 128 MiB |

The image file travels to the machine as a Limine module and the bootloader loads
the **whole file** into RAM, so the file size is guest RAM.  The reference guest has
~457 MiB usable, so 128M/256M are both fine and `-Size 512M` is **not** bootable
there.  If you need the smallest possible image, use `python3-minimal` instead of
`python3` in `packages.txt` (fewer stdlib files); the toolchain prints the size and
warns when the file exceeds the budget.

```
packages.txt     the package list you edit (one name per line, '#' comments)
build_rootfs.ps1 one-shot: packages.txt -> fetch_deps.py -> assert ld.so.cache -> ext2_mkfs.py
debs/*.deb       downloaded package cache
rootfs/...       unpacked tree (+ generated /etc files and /etc/ld.so.cache)
fs_manifest.txt  one line per file: "<rel>:<rel>", consumed by ext2_mkfs.py
```

Each run **rebuilds `rootfs/` from scratch** using exactly the resolved closure, so
removing a line from `packages.txt` really removes those files (the `debs/` cache is
kept, so re-adding them costs no download).
Origin: `github.com/Vincentwen12/Banana_OS` (MIT, (c) Vincentwen12), branch
`main`, fetched 2026-10-03.  The reference project proved this toolchain by
running real Ubuntu 22.04 (jammy) binaries (bash 5.2, coreutils, gcc 11,
python 3.10, vim) on a from-scratch kernel.  Provenance caveat: GitHub is not
reachable from the Banix dev sandbox directly, so the files were fetched through
`ghproxy.net`, and the upstream jsDelivr index reports no tags/commits for the
repository -- this is "branch main as of the fetch date", **not a pinned
commit**.

```
debs/*.deb      downloaded package cache
rootfs/...      unpacked tree (+ generated /etc files and /etc/ld.so.cache)
fs_manifest.txt one line per file: "<rel>:<rel>", consumed by ext2_mkfs.py
```

## 1. fetch_deps.py -- download + unpack

```
python tools/rootfs/fetch_deps.py                        # default package list
python tools/rootfs/fetch_deps.py --packages "python3"    # minimal goal set
python tools/rootfs/fetch_deps.py --packages "nodejs npm" # any list works
python tools/rootfs/fetch_deps.py --offline               # unpack cache only
python tools/rootfs/fetch_deps.py --no-unpack             # download only
python tools/rootfs/fetch_deps.py --mirror http://10.0.0.5/ubuntu
```

The default `TOP_PACKAGES` list targets Banix's first milestone (run
`python3 -S -c "import ..."`): python3 + its runtime libraries first, then
bash/coreutils, then the compiler set.  `nodejs` is deliberately absent -- it is
only the example of "edit the list and re-run".

### The five non-obvious problems this file solves (do NOT "simplify" them)

1. **Dependency expansion**: the jammy `Packages` index (main + universe) is
   parsed and `Depends` is expanded breadth-first, stripping `(= version)` and
   `[arch]` and taking the **first** alternative of every `a | b` clause.
2. **jammy `.deb` quirk**: `data.tar.xz` carries **no uncompressed-size field**,
   so `lzma.decompress()` fails with *"could not determine content size"*.
   We use a streaming `lzma.LZMADecompressor()` loop instead.
3. **No symlink privilege on Windows**: unpacking is done in **two passes** --
   real files first, then every symlink/hardlink member is materialised by
   copying the target's contents (in-tar target first, then an already-unpacked
   file on disk, which covers links that point into another `.deb`).
4. **`/etc/ld.so.cache` must be generated by hand** (the expensive one).
   Ubuntu's `ld.so` does **not** search the multiarch directories by default --
   it relies entirely on the cache; without it every `DT_NEEDED` load fails with
   *"cannot stat shared object"*, which looks like "the program is missing".
   We write the glibc 2.35 binary format: magic `glibc-ld.so.cache` + version
   `1.1`, 48-byte header, 24-byte `file_entry_new` (`flags=3` = FLAG_ELF_LIBC6),
   key/value are offsets **relative to the file start**, entries sorted by
   `_dl_cache_libcmp` (**numeric runs compare as numbers**, so `libfoo.so.10`
   sorts after `libfoo.so.9`).
5. **alternatives links**: `python3.10 -> python3` and `vim.basic -> vim` do not
   exist inside any `.deb` (they are created by `update-alternatives` at install
   time); we create them by hand.

It also writes `/etc/{passwd,group,nsswitch.conf,hostname,profile,bash.bashrc,ld.so.conf}`
plus `~/.bashrc` and `~/.profile`, filters the payload to
`bin,sbin,lib,lib64,usr,etc` (skipping `doc`/`man`/foreign `include`), and emits
the injection manifest.

## 2. ext2_mkfs.py -- manifest in, ext2 image out

```
python tools/rootfs/ext2_mkfs.py --manifest tools/rootfs/fs_manifest.txt \
    --size 512M --block-size 4096 --blocks-per-group 32768 \
    --inodes-per-group 8192 out/ext2-512m.img

python tools/rootfs/ext2_mkfs.py            # legacy 8M / 1024B single-group
```

No `mkfs.ext2` dependency: the image is assembled in memory (superblock, group
descriptor table, per-group block/inode bitmaps, inode tables, directories,
files, symlinks, single/double indirect blocks) and written out, so it works on
Windows and on CI alike.  `--blocks-per-group` matters: 512M/4096B with the
default 8192 gives 16 groups, with 32768 it gives the 4 groups the reference
project used.  After writing, `verify_image()` re-parses the superblock and the
first group descriptor and asserts them, so a silent layout regression is caught
here instead of inside the kernel driver.

## 3. Status / evidence

Verified in this sandbox (offline, no network needed):

* `python -c "import ast; ast.parse(...)"` -- both files parse; both are pure
  ASCII, no BOM.
* **End-to-end unpack test** with a synthetic `.deb` (ar + xz tar containing a
  real file, a symlink, two fake `lib*.so.6`, a `usr/share/doc` file and a
  `usr/include` file):
  `--offline` reported `1 debs, 4 files, 1 links`, the `usr/share/doc` member was
  correctly skipped, the alternatives link `usr/bin/python3 <- python3.10` was
  created, and it produced `etc/ld.so.cache = 184 bytes`
  (48 header + 2x24 entries + 88 strings, magic `glibc-ld.so.cache`, version
  `1.1`, first entry `flags=3, key_off=96, val_off=106`), plus a 15-entry
  manifest.
* **ext2 image test**: 8M/1024B single-group and 8M/1024B/--blocks-per-group
  2048 (4 groups) both wrote real images and passed `verify_image`
  (`magic=0xef53 state=1 ... bpg=2048 ipg=128 groups=4`).  The 512M/4096B
  geometry was computed in memory: `blocks=131072 groups=4 total_inodes=32768
  it_blocks/group=256`, matching the reference project's 512 MB layout.

Two porting defects were caught by these tests and are fixed: (a) the
`gen_ld_so_cache()` call had been dropped from `write_configs()`, so no cache was
written (the exact failure mode of pitfall 4); (b) `verify_image()` read
`s_blocks_per_group`/`s_inodes_per_group` from the wrong superblock offsets
(the first `<III` at 0x14 is `first_data_block/log_block_size/log_frag_size`).

## 4. What Banix still lacks before this rootfs can actually run

The image is necessary but not sufficient.  Measured against `docs/linux-abi.md`
and `docs/linux-abi-l1.md` in this repository:

1. **`syscall`/`sysret` entry** (EFER.SCE+NXE, STAR/LSTAR/FMASK, dedicated kernel
   stack, 16-register user snapshot).  Jammy binaries issue `syscall`; Banix
   currently only has `int $0x80`.
2. **`PT_INTERP` / `ld.so` loading**: `ET_DYN` bias, map the interpreter into the
   same address space, jump to the **interpreter's** entry, and build the user
   stack with `argc/argv/envp/auxv` (`AT_BASE`, `AT_ENTRY`, `AT_PHDR`, `AT_PHENT`,
   `AT_PHNUM`, `AT_PAGESZ`, `AT_RANDOM`, `AT_PLATFORM`, `AT_UID/EUID/GID/EGID`,
   `AT_CLKTCK`, `AT_SECURE`, `AT_EXECFN`, `AT_NULL`) with RSP 16-byte aligned.
   **The `/etc/ld.so.cache` we generate is only useful once an `ld.so` runs.**
3. **File-backed `mmap`** (ld.so maps `.so` segments with `MAP_PRIVATE`, and
   relocates with `MAP_FIXED`), plus `munmap` that really releases pages.
4. **`mprotect`** (Banix has no equivalent yet): the reference implementation is
   a stub that returns 0 without touching PTEs -- see `docs/linux-abi.md` 4.
5. **`futex`** (WAIT/WAKE), **`arch_prctl`** (TLS: per-task `fs_base/gs_base`,
   restored before **every** return to user mode -- this is measured, see
   `fix-fsbase-tls-crash.md`), and **`set_tid_address`**.
6. **Signals**: `rt_sigaction`/`rt_sigprocmask`/`rt_sigreturn` with a 144-byte
   sigframe (restorer address, signum, full 16-register snapshot) and a restorer
   stub; needed by bash's job control and python's runtime.
7. **`/proc` minimal subset** (`/proc/uptime`, `/proc/self/status`, a process
   listing) -- python/glibc read these during startup.
8. **`select`/`pselect6` + `ioctl(TCGETS/TCSETS/TIOCGWINSZ)`** -- without
   `select`, bash prints its prompt and exits.
9. **512 MB rootfs delivery path**.  Today Banix ships `ext2.img` as a **Limine
   module** (40,960 B by current measurement).  Limine modules are handed to the
   kernel as **in-memory buffers**, so a 512 MB image cannot travel that way.
   The rootfs must instead be attached as a **block device (ATA PIO / virtio)
   and mounted by the ext2 driver**.  That means, on the Banix side: an ATA
   driver path for the image, a way to point QEMU at it (`-drive`), and an
   ext2 driver able to handle **multi-group** images (4096-byte blocks, 4+
   groups, bitmap/inode-table per group) -- the current Banix ext2 support is
   read-only and its group-count coverage has **not been verified by me**.
10. **`fs_manifest.txt` path resolution**: `ext2_mkfs.py` accepts both
    `bin/bash:/bin/bash` (fetch_deps form, relative to `tools/rootfs/rootfs/`)
    and an explicit host path, so the two tools can be chained without editing.

## 5. Re-running the checks

```
C:\Program Files\Python313\python.exe -c "import ast,sys; [ast.parse(open(p,encoding='utf-8').read(),p) for p in sys.argv[1:]]" tools/rootfs/fetch_deps.py tools/rootfs/ext2_mkfs.py
python tools/rootfs/fetch_deps.py --packages python3      # needs network + ~40 MB disk
python tools/rootfs/ext2_mkfs.py --manifest tools/rootfs/fs_manifest.txt --size 512M --block-size 4096 --blocks-per-group 32768 --inodes-per-group 8192 build/ext2-512m.img
```

Building the 512 MB image allocates the whole image in memory (a `bytearray`) and
writes it in one go -- expect ~512 MB of RAM and disk for that invocation.
