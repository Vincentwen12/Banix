#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Banix initramfs image builder (phase 5).

Produces the tiny "BANIXFS1" archive that the kernel unpacks into the rootfs
(ramfs/tmpfs).  The format is deliberately trivial: tar would cost a few hundred
lines of parser for no benefit at this stage, and we want the on-disk shape to be
something we can verify byte for byte.

Format (all little-endian):

    header:  magic "BANIXFS1"  8 bytes
             u32 entry_count
    entry :  u32 type          1 = regular file, 2 = directory
             u32 mode          permission bits (see include/banix/stat.h)
             u64 size          payload size in bytes (0 for directories)
             u16 namelen       name length, WITHOUT a NUL terminator
             u16 reserved      must be 0
             name              namelen bytes, relative path e.g. "bin/ls.bex"
             payload           size bytes (files only)

Names must not contain "..", a leading "/", or a NUL.  Intermediate directories
are created by the kernel unpacker, so "bin/ls.bex" works without listing "bin".

The script re-parses its own output afterwards and asserts the recovered tree
matches what was intended -- the same "generate then self-check" approach as
tools/mkimage.py, so a silent layout bug cannot reach the kernel.

This file is intentionally pure ASCII, and has no BOM.
"""

import argparse
import os
import struct
import sys

MAGIC = b"BANIXFS1"
TYPE_FILE = 1
TYPE_DIR = 2

# Permission defaults, mirroring include/banix/stat.h
MODE_FILE = 0o644
MODE_DIR = 0o755

DEFAULT_FILES = [
    # (target path, mode, content)
    ("hello.txt", MODE_FILE, b"hello from the initramfs\n"),
    ("etc/motd", MODE_FILE, b"Banix phase 5 rootfs\n"),
]

# Phase 7 / L1 fixture: the real dynamic loader plus one small dynamically linked
# program, so the kernel ELF loader can be exercised end to end (find PT_INTERP,
# jump into ld.so, resolve DT_NEEDED) without shipping an 8 MB userland.
#
# Both are taken (read-only) from the Ubuntu jammy closure built by
# tools/rootfs/fetch_deps.py, and are added ONLY when present -- a checkout
# without tools/rootfs/rootfs/ still produces the base image.
#
#   lib64/ld-linux-x86-64.so.2   240,936 bytes  (the path elf.c looks up)
#   bin/ldsotest                  26,928 bytes  (coreutils "true"; SILENT -- the
#                                                judge can only use its exit code)
#   bin/ldsoecho                  coreutils "echo"; PRINTS, so the milestone can
#                                 be asserted on output ("hi") rather than only
#                                 on an exit status
#
# MINIMAL RUNTIME CLOSURE for the fixture:
#   lib/x86_64-linux-gnu/libc.so.6  2,216,304 bytes  (ldsotest's DT_NEEDED)
#   etc/ld.so.cache                     6,488 bytes  (81 entries)
# Without the first, a jump into ld.so ends at a missing DT_NEEDED ("half a
# criterion"); without the cache, ld.so takes its no-cache fallback path --
# Ubuntu's ld.so does NOT search the multiarch directories by default and relies
# entirely on ld.so.cache (see tools/rootfs/fetch_deps.py, pitfall 4).
L1_FIXTURES = [
    # (host path relative to the repo root, target path in the image, mode)
    ("tools/rootfs/rootfs/lib64/ld-linux-x86-64.so.2",
     "lib64/ld-linux-x86-64.so.2", MODE_FILE),
    ("tools/rootfs/rootfs/bin/true", "bin/ldsotest", 0o755),
    # Non-silent L1 judge: coreutils `echo` is dynamically linked as well, but
    # unlike `true` it PRINTS.  That turns the dynamic-linking milestone into an
    # output assertion instead of an exit-code-only one: sync-core / arch-cpu
    # spawn /bin/ldsoecho and expect the line "hi".
    ("tools/rootfs/rootfs/bin/echo", "bin/ldsoecho", 0o755),
    # task-B: gconv data for the dynamic fixtures.  ldsoecho (coreutils `echo`) formats
    # its output through glibc's data-conversion machinery, so the modules must be on the
    # image.  glibc reads gconv-modules.cache; the modules live next to it.  A missing
    # source file is NOT silent: the loader prints "note: L1 fixture source missing".
    #
    # The module file names are the ones gconv-modules.cache actually references, NOT the
    # charset aliases: the ASCII/Latin-1 conversions are served by ISO646.so and
    # ISO8859-1.so.  (An earlier revision listed "ANSI_X3.4-1968.so" / "ISO-8859-1.so",
    # which no glibc package ships -- those are aliases in the cache, not file names, so
    # both sources were always reported missing and dev.ps1 died on the stderr note.)
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/gconv-modules",
     "usr/lib/x86_64-linux-gnu/gconv/gconv-modules", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache",
     "usr/lib/x86_64-linux-gnu/gconv/gconv-modules.cache", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/gconv-modules.d/gconv-modules-extra.conf",
     "usr/lib/x86_64-linux-gnu/gconv/gconv-modules.d/gconv-modules-extra.conf", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/ISO646.so",
     "usr/lib/x86_64-linux-gnu/gconv/ISO646.so", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/ISO8859-1.so",
     "usr/lib/x86_64-linux-gnu/gconv/ISO8859-1.so", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/UTF-16.so",
     "usr/lib/x86_64-linux-gnu/gconv/UTF-16.so", MODE_FILE),
    ("tools/rootfs/rootfs/usr/lib/x86_64-linux-gnu/gconv/UTF-32.so",
     "usr/lib/x86_64-linux-gnu/gconv/UTF-32.so", MODE_FILE),
    ("tools/rootfs/rootfs/lib/x86_64-linux-gnu/libc.so.6",
     "lib/x86_64-linux-gnu/libc.so.6", MODE_FILE),
    ("tools/rootfs/rootfs/etc/ld.so.cache", "etc/ld.so.cache", MODE_FILE),
]


class BuildError(Exception):
    pass


def validate_name(name):
    if not name:
        raise BuildError("empty entry name")
    if name.startswith("/"):
        raise BuildError("entry name must be relative, got %r" % name)
    if "\0" in name:
        raise BuildError("entry name contains NUL: %r" % name)
    parts = name.split("/")
    for p in parts:
        if p in ("", ".", ".."):
            raise BuildError("illegal path component %r in %r" % (p, name))
    if len(name.encode("utf-8")) > 255:
        raise BuildError("entry name too long: %r" % name)
    return name.encode("utf-8")


def build(entries):
    """entries: list of (name, type, mode, payload_bytes)"""
    out = bytearray()
    out += MAGIC
    out += struct.pack("<I", len(entries))
    for name, etype, mode, payload in entries:
        nb = validate_name(name)
        if etype not in (TYPE_FILE, TYPE_DIR):
            raise BuildError("bad type for %r" % name)
        if etype == TYPE_DIR and payload:
            raise BuildError("directory %r must have no payload" % name)
        out += struct.pack("<IIQHH", etype, mode, len(payload), len(nb), 0)
        out += nb
        out += payload
    return bytes(out)


def parse(image):
    """Independent re-parse used by the self-check."""
    if len(image) < 12:
        raise BuildError("image shorter than the header")
    if image[0:8] != MAGIC:
        raise BuildError("bad magic")
    (count,) = struct.unpack_from("<I", image, 8)
    off = 12
    seen = []
    dirs = set()
    for i in range(count):
        if off + 20 > len(image):
            raise BuildError("entry %d header runs past the end" % i)
        etype, mode, size, namelen, reserved = struct.unpack_from("<IIQHH", image, off)
        off += 20
        if reserved != 0:
            raise BuildError("entry %d has non-zero reserved field" % i)
        if namelen == 0 or off + namelen > len(image):
            raise BuildError("entry %d name runs past the end" % i)
        name = image[off:off + namelen].decode("utf-8")
        off += namelen
        if etype not in (TYPE_FILE, TYPE_DIR):
            raise BuildError("entry %d has bad type %d" % (i, etype))
        payload = b""
        if etype == TYPE_FILE:
            if off + size > len(image):
                raise BuildError("entry %d payload runs past the end" % i)
            payload = image[off:off + size]
            off += size
        elif size != 0:
            raise BuildError("directory %r has a payload" % name)
        dirs.add(name)
        seen.append((name, etype, mode, payload))
    if off != len(image):
        raise BuildError("trailing bytes: parsed %d of %d" % (off, len(image)))
    return seen


def self_check(image, want):
    got = parse(image)
    if len(got) != len(want):
        raise BuildError("entry count %d != expected %d" % (len(got), len(want)))
    for (gname, gtype, gmode, gpay), (wname, wtype, wmode, wpay) in zip(got, want):
        if gname != wname:
            raise BuildError("name %r != %r" % (gname, wname))
        if gtype != wtype:
            raise BuildError("type mismatch for %r" % gname)
        if gmode != wmode:
            raise BuildError("mode mismatch for %r" % gname)
        if gpay != wpay:
            raise BuildError("payload mismatch for %r (%d vs %d bytes)"
                             % (gname, len(gpay), len(wpay)))
    return len(got)


def load_host_file(path):
    with open(path, "rb") as f:
        return f.read()


def main():
    ap = argparse.ArgumentParser(
        description="Build a Banix initramfs image (BANIXFS1 format).")
    ap.add_argument("--out", required=True, help="output image path")
    ap.add_argument("--no-defaults", action="store_true",
                    help="do not include the built-in fixture files")
    ap.add_argument("--add", action="append", default=[],
                    metavar="HOSTFILE=TARGET[:OCTALMODE]",
                    help="add a host file under a target path (repeatable). "
                         "'=' separates the pair because host paths contain ':' "
                         "on Windows (drive letters)")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the self-check (debugging only)")
    args = ap.parse_args()

    entries = []
    try:
        if not args.no_defaults:
            # implicit directories come from the unpacker, but listing them
            # explicitly makes the image self-describing. /mnt is here because it
            # is the conventional mountpoint for the ext2 image -- the kernel also
            # creates it defensively, so neither side is a single point of failure.
            entries.append(("bin", TYPE_DIR, MODE_DIR, b""))
            entries.append(("etc", TYPE_DIR, MODE_DIR, b""))
            entries.append(("mnt", TYPE_DIR, MODE_DIR, b""))
            entries.append(("lib64", TYPE_DIR, MODE_DIR, b""))
            for name, mode, payload in DEFAULT_FILES:
                entries.append((name, TYPE_FILE, mode, payload))

            # Optional L1 fixture (see L1_FIXTURES).  Kept inside the defaults
            # block so --no-defaults still yields exactly the bare image.
            repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            for host_rel, target, mode in L1_FIXTURES:
                host = os.path.join(repo_root, host_rel)
                if not os.path.isfile(host):
                    sys.stderr.write("note: L1 fixture source missing, skipped: %s\n"
                                     % host_rel)
                    continue
                payload = load_host_file(host)
                entries.append((target, TYPE_FILE, mode, payload))
                print("L1 fixture: %s -> %s (%d bytes)"
                      % (host_rel, target, len(payload)))

        for spec in args.add:
            if "=" not in spec:
                raise BuildError("bad --add spec (want HOSTFILE=TARGET[:MODE]): %r" % spec)
            pair, target = spec.split("=", 1)
            mode = MODE_FILE
            if ":" in target:
                target, _, mode_s = target.rpartition(":")
                try:
                    mode = int(mode_s, 8)
                except ValueError:
                    raise BuildError("bad octal mode in --add spec: %r" % spec)
            if not target:
                raise BuildError("empty target path in --add spec: %r" % spec)
            if not os.path.isfile(pair):
                raise BuildError("host file not found: %s" % pair)
            entries.append((target, TYPE_FILE, mode, load_host_file(pair)))

        image = build(entries)
    except (BuildError, OSError) as e:
        sys.stderr.write("initramfs generation failed: %s\n" % e)
        return 1

    outdir = os.path.dirname(os.path.abspath(args.out))
    if outdir and not os.path.isdir(outdir):
        os.makedirs(outdir, exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(image)

    total = len(image)
    files = sum(1 for e in entries if e[1] == TYPE_FILE)
    dirs = sum(1 for e in entries if e[1] == TYPE_DIR)
    print("image written: %s (%d bytes, %d entries: %d files, %d dirs)"
          % (args.out, total, len(entries), files, dirs))

    if not args.no_verify:
        try:
            n = self_check(image, entries)
        except BuildError as e:
            try:
                os.remove(args.out)
            except OSError:
                pass
            sys.stderr.write("initramfs self-check FAILED: %s\n" % e)
            sys.stderr.write("removed the bad image: %s\n" % args.out)
            return 1
        print("self-check passed: re-parsed %d entries, names/modes/payloads all match" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
