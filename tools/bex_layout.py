#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Frozen .bex header layout, shared by the packer and any future tooling.

This is the Python mirror of include/banix/bex.h.  Keeping it in one module means
tools/bex_pack.py never hand-rolls the struct format, and the assert below makes a
layout mistake fail immediately instead of producing silently misaligned images.

Any change here MUST be mirrored in include/banix/bex.h (and bump BEX_VERSION if
it is a breaking change).  The header is a cross-boundary ABI.

This file is intentionally pure ASCII and has no BOM.
"""

import struct

MAGIC = 0x00584542          # 'B','E','X','\0' little-endian
VERSION = 1
ARCH = 1                    # BEX_ARCH_X86_64

FLAG_STATIC = 1 << 0
FLAG_PIE = 1 << 1           # reserved; phase 6 rejects it
FLAG_KNOWN = FLAG_STATIC | FLAG_PIE

HEADER_SIZE = 136
PAGE_SIZE = 4096

# User address layout (authority: include/kernel/vspace.h)
IMAGE_BASE = 0x400000
VSPACE_USER_TOP = 0x0000800000000000

DEFAULT_STACK_SIZE = 64 * 1024
MAX_STACK_SIZE = 1024 * 1024

BRK_ALIGN = 0x200000

# 4 x u32 (magic, version, arch, flags)
# then 9 x u64 (entry, code_off, code_size, code_vaddr, data_off, data_size,
#               data_vaddr, bss_size, stack_size)
# then 6 x u64 reserved  ->  15 u64 total
# 16 + 15*8 = 136
_FMT = "<IIII" + "Q" * 15

# Fail loudly at import time if the arithmetic above is ever wrong.
assert struct.calcsize(_FMT) == HEADER_SIZE, \
    "bex header layout is %d bytes, expected %d" % (struct.calcsize(_FMT), HEADER_SIZE)

_FIELDS = ("entry", "code_off", "code_size", "code_vaddr",
           "data_off", "data_size", "data_vaddr", "bss_size", "stack_size")


def build_header(*, entry, code_off, code_size, code_vaddr,
                 data_off, data_size, data_vaddr, bss_size,
                 stack_size=0, flags=FLAG_STATIC, version=VERSION, arch=ARCH):
    """Serialise a .bex header.  reserved[] is always written as zeros."""
    for name, value in (("entry", entry), ("code_off", code_off),
                        ("code_size", code_size), ("code_vaddr", code_vaddr),
                        ("data_off", data_off), ("data_size", data_size),
                        ("data_vaddr", data_vaddr), ("bss_size", bss_size),
                        ("stack_size", stack_size)):
        if value < 0 or value >> 64:
            raise ValueError("%s does not fit in u64: %r" % (name, value))
    if flags & ~FLAG_KNOWN:
        raise ValueError("unknown .bex flags: 0x%x" % flags)

    return struct.pack(_FMT,
                       MAGIC & 0xFFFFFFFF, version & 0xFFFFFFFF,
                       arch & 0xFFFFFFFF, flags & 0xFFFFFFFF,
                       entry, code_off, code_size, code_vaddr,
                       data_off, data_size, data_vaddr, bss_size,
                       stack_size,
                       0, 0, 0, 0, 0, 0)


def parse_header(image):
    """Read a .bex header back.  Raises ValueError on a short buffer."""
    if len(image) < HEADER_SIZE:
        raise ValueError("image is %d bytes, shorter than the %d-byte header"
                         % (len(image), HEADER_SIZE))
    vals = struct.unpack_from(_FMT, image, 0)
    h = {"magic": vals[0], "version": vals[1], "arch": vals[2], "flags": vals[3]}
    for i, name in enumerate(_FIELDS):
        h[name] = vals[4 + i]
    h["reserved"] = list(vals[13:19])
    return h
