#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Banix .bex packer (phase 6).

Converts a static ELF64 executable into Banix's own .bex format (see
include/banix/bex.h).  We parse the ELF program headers directly rather than
going through `objcopy -O binary`: objcopy would flatten the image and we would
lose the segment boundaries, the per-segment permissions and the bss size -- all
of which the .bex header carries explicitly.

Mapping ELF -> .bex:
    code  = the PT_LOAD with PF_X                 (file bytes at p_offset)
    data  = the PT_LOAD with PF_W (and not PF_X)  (file bytes at p_offset)
    bss   = data.p_memsz - data.p_filesz          (zero-filled by the loader)

A program with no writable data at all (all buffers on the stack) legitimately
produces data_size == 0 / bss_size == 0.  That is a normal, expressible case --
the loader must accept it, so the packer emits it rather than inventing a data
segment.

We refuse rather than guess:
  * ET_EXEC only (the loader has no relocations and no interpreter);
  * PT_INTERP / PT_DYNAMIC present -> refuse;
  * more than two PT_LOAD segments -> refuse (the .bex header describes exactly
    two).  This is a real constraint of our linker script; the error says so.
  * entry outside the code segment, unaligned vaddrs, vaddr below the image base.

A self-check re-parses the produced file and compares the header and both
segment payloads byte for byte.

This file is intentionally pure ASCII and has no BOM.
"""

import argparse
import os
import struct
import sys

import bex_layout as B  # same-directory helper with the frozen header layout


class PackError(Exception):
    pass


def read_elf(path):
    with open(path, "rb") as f:
        blob = f.read()

    if len(blob) < 64 or blob[0:4] != b"\x7fELF":
        raise PackError("not an ELF file: %s" % path)
    if blob[4] != 2:
        raise PackError("not ELF64 (EI_CLASS=%d)" % blob[4])
    if blob[5] != 1:
        raise PackError("not little-endian (EI_DATA=%d)" % blob[5])

    (e_type, e_machine, _e_version, e_entry, e_phoff, _e_shoff, _e_flags,
     _e_ehsize, e_phentsize, e_phnum) = struct.unpack_from("<HHIQQQIHHH", blob, 16)

    if e_type != 2:
        raise PackError("ELF type %d is not ET_EXEC (ET_DYN/PIE is not supported)" % e_type)
    if e_machine != 62:
        raise PackError("ELF machine %d is not x86-64 (62)" % e_machine)
    if e_phentsize != 56:
        raise PackError("unexpected e_phentsize %d (want 56)" % e_phentsize)

    loads = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        if off + 56 > len(blob):
            raise PackError("program header %d runs past the end of the file" % i)
        (p_type, p_flags, p_offset, p_vaddr, _p_paddr,
         p_filesz, p_memsz, _p_align) = struct.unpack_from("<IIQQQQQQ", blob, off)

        if p_type == 3:
            raise PackError("ELF has PT_INTERP (dynamic) - the Banix loader rejects it")
        if p_type == 2:
            raise PackError("ELF has PT_DYNAMIC - the Banix loader rejects it")
        if p_type != 1:
            continue                      # PT_GNU_STACK etc. are ignored on purpose
        if p_memsz < p_filesz:
            raise PackError("PT_LOAD has p_memsz < p_filesz")
        if p_memsz == 0:
            continue                      # an empty segment carries no information
        if off + 0 == 0:
            pass
        if p_offset + p_filesz > len(blob):
            raise PackError("PT_LOAD file range runs past the end of the file")
        loads.append(dict(flags=p_flags, offset=p_offset, vaddr=p_vaddr,
                          filesz=p_filesz, memsz=p_memsz))

    if not loads:
        raise PackError("ELF has no non-empty PT_LOAD segment")
    if len(loads) > 2:
        raise PackError(
            "ELF has %d PT_LOAD segments but .bex describes exactly code+data; "
            "merge .rodata into the text segment in the linker script" % len(loads))

    return blob, e_entry, loads


def extract(blob, entry, loads):
    exec_loads = [s for s in loads if s["flags"] & 1]
    write_loads = [s for s in loads if (s["flags"] & 2) and not (s["flags"] & 1)]

    if not exec_loads:
        raise PackError("ELF has no executable (PF_X) PT_LOAD segment")
    if len(exec_loads) > 1:
        raise PackError("ELF has %d executable PT_LOAD segments, want 1" % len(exec_loads))

    code = exec_loads[0]
    data = write_loads[0] if write_loads else None

    # An RWX segment would land in both lists; reject it rather than silently
    # dropping the W bit (which would make the program fault on its first store).
    for s in loads:
        if (s["flags"] & 1) and (s["flags"] & 2):
            raise PackError("PT_LOAD is RWX; split code and data in the linker script")

    if code["memsz"] != code["filesz"]:
        raise PackError("code segment has bss (memsz %d != filesz %d); put writable "
                        "data in its own segment" % (code["memsz"], code["filesz"]))

    if not (code["vaddr"] <= entry < code["vaddr"] + code["filesz"]):
        raise PackError("entry 0x%x is outside the code segment [0x%x, 0x%x)"
                        % (entry, code["vaddr"], code["vaddr"] + code["filesz"]))
    if code["vaddr"] < B.IMAGE_BASE:
        raise PackError("code vaddr 0x%x is below the image base 0x%x"
                        % (code["vaddr"], B.IMAGE_BASE))
    for s in ([code] + ([data] if data else [])):
        if s["vaddr"] % B.PAGE_SIZE != 0:
            raise PackError("segment vaddr 0x%x is not 4 KiB aligned" % s["vaddr"])
        if s["vaddr"] + s["memsz"] >= B.VSPACE_USER_TOP:
            raise PackError("segment [0x%x, 0x%x) reaches the user top"
                            % (s["vaddr"], s["vaddr"] + s["memsz"]))

    if data is not None:
        c_end = code["vaddr"] + code["filesz"]
        if not (data["vaddr"] >= c_end or data["vaddr"] + data["memsz"] <= code["vaddr"]):
            raise PackError("code and data segments overlap")

    code_bytes = blob[code["offset"]:code["offset"] + code["filesz"]]
    data_bytes = blob[data["offset"]:data["offset"] + data["filesz"]] if data else b""
    bss_size = (data["memsz"] - data["filesz"]) if data else 0

    return code, code_bytes, data, data_bytes, bss_size


def pack(elf_path):
    blob, entry, loads = read_elf(elf_path)
    code, code_bytes, data, data_bytes, bss_size = extract(blob, entry, loads)

    header_size = B.HEADER_SIZE
    code_off = header_size
    data_off = code_off + len(code_bytes)
    data_off = (data_off + 15) & ~15        # keep the data segment 16-byte aligned

    hdr = B.build_header(
        entry=entry,
        code_off=code_off, code_size=len(code_bytes), code_vaddr=code["vaddr"],
        data_off=(data_off if data_bytes else 0),
        data_size=len(data_bytes),
        data_vaddr=(data["vaddr"] if data else 0),
        bss_size=bss_size,
        stack_size=0,                        # 0 = loader default (64 KiB)
        flags=B.FLAG_STATIC)

    out = bytearray()
    out += hdr
    out += code_bytes
    out += b"\0" * (data_off - code_off - len(code_bytes))
    out += data_bytes
    return bytes(out)


def self_check(image, elf_path):
    """Re-parse with an independent reader and compare against intent."""
    blob, entry, loads = read_elf(elf_path)
    code, code_bytes, data, data_bytes, bss_size = extract(blob, entry, loads)

    h = B.parse_header(image)
    if h["magic"] != B.MAGIC:
        raise PackError("self-check: bad magic in the produced file")
    if h["version"] != B.VERSION or h["arch"] != B.ARCH:
        raise PackError("self-check: version/arch wrong")
    if h["flags"] != B.FLAG_STATIC:
        raise PackError("self-check: flags wrong (%d)" % h["flags"])
    if h["entry"] != entry:
        raise PackError("self-check: entry %#x != %#x" % (h["entry"], entry))
    if h["code_size"] != len(code_bytes) or h["code_vaddr"] != code["vaddr"]:
        raise PackError("self-check: code geometry mismatch")
    if h["data_size"] != len(data_bytes):
        raise PackError("self-check: data_size mismatch")
    if h["bss_size"] != bss_size:
        raise PackError("self-check: bss_size mismatch")
    if any(h["reserved"]):
        raise PackError("self-check: reserved[] must be zero")
    if image[h["code_off"]:h["code_off"] + h["code_size"]] != code_bytes:
        raise PackError("self-check: code bytes differ")
    if data_bytes:
        if image[h["data_off"]:h["data_off"] + h["data_size"]] != data_bytes:
            raise PackError("self-check: data bytes differ")
    if code["vaddr"] + code["filesz"] > B.VSPACE_USER_TOP:
        raise PackError("self-check: code runs past the user top")
    return h


def main():
    ap = argparse.ArgumentParser(
        description="Pack a static ELF64 executable into a Banix .bex image.")
    ap.add_argument("--in", dest="src", required=True, help="input ELF64 (ET_EXEC)")
    ap.add_argument("--out", dest="dst", required=True, help="output .bex path")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the self-check (debugging only)")
    args = ap.parse_args()

    try:
        image = pack(args.src)
    except (PackError, OSError) as e:
        sys.stderr.write("bex_pack: %s\n" % e)
        return 1

    outdir = os.path.dirname(os.path.abspath(args.dst))
    if outdir and not os.path.isdir(outdir):
        os.makedirs(outdir, exist_ok=True)
    with open(args.dst, "wb") as f:
        f.write(image)

    try:
        h = B.parse_header(image)
        print("packed: %s -> %s (%d bytes; code %d @0x%x, data %d @0x%x, bss %d)"
              % (os.path.basename(args.src), args.dst, len(image),
                 h["code_size"], h["code_vaddr"], h["data_size"],
                 h["data_vaddr"], h["bss_size"]))
    except PackError as e:
        sys.stderr.write("bex_pack: header unreadable after writing: %s\n" % e)
        return 1

    if not args.no_verify:
        try:
            self_check(image, args.src)
        except PackError as e:
            try:
                os.remove(args.dst)
            except OSError:
                pass
            sys.stderr.write("bex_pack self-check FAILED: %s\n" % e)
            sys.stderr.write("removed the bad image: %s\n" % args.dst)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
