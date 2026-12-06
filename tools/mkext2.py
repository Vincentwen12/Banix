#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Banix ext2 test-image builder (phase 5).

Generates a small, fully deterministic ext2 filesystem so the read-only ext2
driver can be tested without a block device: the image travels to the kernel as a
Limine module and `ext2_mount_mem()` parses it straight out of memory.

This generator and src/kernel/fs/ext2.c are two INDEPENDENT implementations of the
same on-disk format.  If the kernel lists exactly what this script intended, both
are validated at once -- which is the whole point of shipping a generator rather
than a checked-in binary blob.

Image shape (all little-endian):

    1024-byte blocks, single block group, revision 1, 128-byte inodes
    block 0        boot block (zero)
    block 1        superblock
    block 2        group descriptor table (1 entry)
    block 3        block bitmap
    block 4        inode bitmap
    block 5..8     inode table (32 inodes * 128 bytes = 4 blocks)
    block 9        /            directory data
    block 10       /hello.txt   data
    block 11..22   /big.bin     first 12 KiB (direct blocks)
    block 23       /big.bin     single-indirect block (256 pointers)
    block 24..31   /big.bin     remaining 8 KiB (via the indirect block)
    block 32       /sub         directory data
    block 33       /sub/nested.txt data

/big.bin is 20480 bytes on purpose: 12 direct blocks only cover 12 KiB, so the
reader MUST follow the single-indirect block.  Its payload is a position-sensitive
pattern, so an off-by-one-block bug shows up as a content mismatch rather than
silently reading plausible bytes.

The script re-parses its own output with a separate reader and checks every name,
size and byte, mirroring the "generate then self-check" style of mkimage.py.

This file is intentionally pure ASCII and has no BOM.
"""

import argparse
import os
import struct
import sys

BLOCK_SIZE = 1024
LOG_BLOCK_SIZE = 0          # 1024 << 0
BLOCKS_COUNT = 40
INODES_COUNT = 32
INODES_PER_GROUP = 32
BLOCKS_PER_GROUP = 8192
INODE_SIZE = 128
FIRST_DATA_BLOCK = 1        # 1 for 1 KiB blocks
SUPERBLOCK_OFFSET = 1024    # always block 1 for 1 KiB
MAGIC = 0xEF53

BLK_GDT = 2
BLK_BBMAP = 3
BLK_IBMAP = 4
BLK_ITABLE = 5
BLK_ROOT = 9
BLK_HELLO = 10
BLK_BIG_FIRST = 11          # 12 direct blocks: 11..22
BLK_BIG_INDIRECT = 23
BLK_BIG_REST = 24           # 8 blocks: 24..31
BLK_SUB = 32
BLK_NESTED = 33

INO_ROOT = 2
INO_HELLO = 3
INO_BIG = 4
INO_SUB = 5
INO_NESTED = 6

BIG_SIZE = 20480            # 20 KiB -> forces the single-indirect path
HELLO = b"hello from ext2\n"
NESTED = b"nested file in /sub\n"

FT_REG = 1
FT_DIR = 2

MODE_DIR = 0o40755
MODE_FILE = 0o100644


class BuildError(Exception):
    pass


def big_payload(n=BIG_SIZE):
    """Position-sensitive pattern: off-by-one shows up as a mismatch."""
    return bytes(((i * 7 + 13) & 0xFF) for i in range(n))


def dir_block(entries):
    """entries: [(inode, file_type, name)] -> one full block of directory data.

    rec_len of every entry is 8 + align4(namelen); the LAST entry is stretched to
    the end of the block, which is what ext2 requires.
    """
    out = bytearray()
    for i, (ino, ftype, name) in enumerate(entries):
        nb = name.encode("ascii")
        if len(nb) > 255:
            raise BuildError("name too long: %r" % name)
        need = (8 + len(nb) + 3) & ~3
        if i == len(entries) - 1:
            rec_len = BLOCK_SIZE - len(out)
            if rec_len < need:
                raise BuildError("directory entries do not fit in one block")
        else:
            rec_len = need
        out += struct.pack("<IHBB", ino, rec_len, len(nb), ftype)
        out += nb
        out += b"\0" * (rec_len - 8 - len(nb))
    if len(out) != BLOCK_SIZE:
        raise BuildError("directory block is %d bytes, expected %d" % (len(out), BLOCK_SIZE))
    return bytes(out)


def inode(mode, size, blocks512, links, block_ptrs, mtime):
    """Build one 128-byte ext2 rev1 inode."""
    raw = struct.pack("<HHIIIIIHHII",
                      mode & 0xFFFF,
                      0,               # i_uid
                      size & 0xFFFFFFFF,
                      mtime,           # i_atime
                      mtime,           # i_ctime
                      mtime,           # i_mtime
                      0,               # i_dtime
                      0,               # i_gid
                      links & 0xFFFF,
                      blocks512 & 0xFFFFFFFF,
                      0)               # i_flags
    # that is 2+2+4+4+4+4+4+2+2+4+4 = 36 bytes; i_osd1 next
    raw += struct.pack("<I", 0)                       # i_osd1
    assert len(raw) == 40, len(raw)
    ptrs = list(block_ptrs) + [0] * (15 - len(block_ptrs))
    raw += struct.pack("<15I", *ptrs)                 # 40..99
    raw += struct.pack("<I", 0)                       # i_generation  100
    raw += struct.pack("<I", 0)                       # i_file_acl    104
    raw += struct.pack("<I", (size >> 32) & 0xFFFFFFFF)  # i_dir_acl/i_size_high 108
    raw += struct.pack("<I", 0)                       # i_faddr       112
    raw += b"\0" * 12                                 # i_osd2        116..127
    if len(raw) != INODE_SIZE:
        raise BuildError("inode is %d bytes, expected %d" % (len(raw), INODE_SIZE))
    return raw


def build():
    img = bytearray(BLOCK_SIZE * BLOCKS_COUNT)
    mtime = 1_700_000_000        # fixed -> byte-for-byte reproducible

    # ---------------------------------------------------------------- data
    def put_block(blk, data):
        if len(data) > BLOCK_SIZE:
            raise BuildError("block %d payload too big" % blk)
        off = blk * BLOCK_SIZE
        img[off:off + len(data)] = data

    root_entries = [
        (INO_ROOT, FT_DIR, "."),
        (INO_ROOT, FT_DIR, ".."),
        (INO_HELLO, FT_REG, "hello.txt"),
        (INO_BIG, FT_REG, "big.bin"),
        (INO_SUB, FT_DIR, "sub"),
    ]
    sub_entries = [
        (INO_SUB, FT_DIR, "."),
        (INO_ROOT, FT_DIR, ".."),
        (INO_NESTED, FT_REG, "nested.txt"),
    ]
    put_block(BLK_ROOT, dir_block(root_entries))
    put_block(BLK_HELLO, HELLO)
    put_block(BLK_SUB, dir_block(sub_entries))
    put_block(BLK_NESTED, NESTED)

    payload = big_payload()
    # first 12 KiB direct
    direct = []
    for i in range(12):
        blk = BLK_BIG_FIRST + i
        direct.append(blk)
        put_block(blk, payload[i * BLOCK_SIZE:(i + 1) * BLOCK_SIZE])
    # remaining 8 KiB through the single-indirect block
    rest = []
    for i in range(8):
        blk = BLK_BIG_REST + i
        rest.append(blk)
        off = (12 + i) * BLOCK_SIZE
        put_block(blk, payload[off:off + BLOCK_SIZE])
    indirect = struct.pack("<256I", *(rest + [0] * (256 - len(rest))))
    put_block(BLK_BIG_INDIRECT, indirect)

    # ---------------------------------------------------------------- inodes
    # The inode table is inode 1-based: the FIRST 128 bytes in the table belong to
    # inode 1.  So build exactly one entry per inode number, in order -- an extra
    # leading slot silently shifts every inode (the self-check caught exactly that).
    big_ptrs = direct + [BLK_BIG_INDIRECT]
    big_blocks512 = (12 + 1 + 8) * (BLOCK_SIZE // 512)
    inodes = [
        b"\0" * INODE_SIZE,                                                 # 1: bad blocks
        inode(MODE_DIR, BLOCK_SIZE, BLOCK_SIZE // 512, 3, [BLK_ROOT], mtime),   # 2: /
        inode(MODE_FILE, len(HELLO), BLOCK_SIZE // 512, 1, [BLK_HELLO], mtime), # 3: hello.txt
        inode(MODE_FILE, BIG_SIZE, big_blocks512, 1, big_ptrs, mtime),      # 4: big.bin
        inode(MODE_DIR, BLOCK_SIZE, BLOCK_SIZE // 512, 2, [BLK_SUB], mtime),    # 5: sub
        inode(MODE_FILE, len(NESTED), BLOCK_SIZE // 512, 1, [BLK_NESTED], mtime),  # 6: nested
    ]
    while len(inodes) < INODES_COUNT:
        inodes.append(b"\0" * INODE_SIZE)
    itable = b"".join(inodes)
    img[BLK_ITABLE * BLOCK_SIZE:BLK_ITABLE * BLOCK_SIZE + len(itable)] = itable

    # ---------------------------------------------------------------- bitmaps
    used_blocks = set(range(0, BLK_ITABLE + (len(itable) // BLOCK_SIZE)))
    used_blocks |= {BLK_ROOT, BLK_HELLO, BLK_SUB, BLK_NESTED, BLK_BIG_INDIRECT}
    used_blocks |= set(direct) | set(rest)
    bbm = bytearray(BLOCK_SIZE)
    for b in used_blocks:
        if b < BLOCKS_COUNT:
            bbm[b // 8] |= 1 << (b % 8)
    img[BLK_BBMAP * BLOCK_SIZE:BLK_BBMAP * BLOCK_SIZE + BLOCK_SIZE] = bbm

    used_inodes = {1, INO_ROOT, INO_HELLO, INO_BIG, INO_SUB, INO_NESTED}
    ibm = bytearray(BLOCK_SIZE)
    for i in used_inodes:
        ibm[i // 8] |= 1 << (i % 8)
    img[BLK_IBMAP * BLOCK_SIZE:BLK_IBMAP * BLOCK_SIZE + BLOCK_SIZE] = ibm

    # ---------------------------------------------------------------- GDT
    free_blocks = BLOCKS_COUNT - len([b for b in used_blocks if b < BLOCKS_COUNT])
    free_inodes = INODES_COUNT - len(used_inodes)
    gdt = struct.pack("<IIIIIHHHHHH",
                      BLK_BBMAP, BLK_IBMAP, BLK_ITABLE,
                      free_blocks, free_inodes, 3,     # used_dirs = / and /sub
                      0, 0, 0, 0, 0)
    gdt = gdt + b"\0" * (BLOCK_SIZE - len(gdt))
    img[BLK_GDT * BLOCK_SIZE:BLK_GDT * BLOCK_SIZE + BLOCK_SIZE] = gdt

    # ---------------------------------------------------------------- superblock
    sb = bytearray(BLOCK_SIZE)
    struct.pack_into("<I", sb, 0, INODES_COUNT)        # s_inodes_count
    struct.pack_into("<I", sb, 4, BLOCKS_COUNT)        # s_blocks_count
    struct.pack_into("<I", sb, 8, 0)                   # s_r_blocks_count
    struct.pack_into("<I", sb, 12, free_blocks)        # s_free_blocks_count
    struct.pack_into("<I", sb, 16, free_inodes)        # s_free_inodes_count
    struct.pack_into("<I", sb, 20, FIRST_DATA_BLOCK)   # s_first_data_block
    struct.pack_into("<I", sb, 24, LOG_BLOCK_SIZE)     # s_log_block_size
    struct.pack_into("<I", sb, 28, LOG_BLOCK_SIZE)     # s_log_frag_size
    struct.pack_into("<I", sb, 32, BLOCKS_PER_GROUP)   # s_blocks_per_group
    struct.pack_into("<I", sb, 36, BLOCKS_PER_GROUP)   # s_frags_per_group
    struct.pack_into("<I", sb, 40, INODES_PER_GROUP)   # s_inodes_per_group
    struct.pack_into("<I", sb, 44, mtime)              # s_mtime
    struct.pack_into("<I", sb, 48, mtime)              # s_wtime
    struct.pack_into("<H", sb, 52, 1)                  # s_mnt_count
    struct.pack_into("<H", sb, 54, 0xFFFF)             # s_max_mnt_count
    struct.pack_into("<H", sb, 56, MAGIC)
    struct.pack_into("<H", sb, 58, 1)                  # s_state = clean
    struct.pack_into("<H", sb, 60, 1)                  # s_errors
    struct.pack_into("<H", sb, 62, 0)                  # s_minor_rev_level
    struct.pack_into("<I", sb, 64, mtime)              # s_lastcheck
    struct.pack_into("<I", sb, 68, 0)                  # s_checkinterval
    struct.pack_into("<I", sb, 72, 0)                  # s_creator_os = linux
    struct.pack_into("<I", sb, 76, 1)                  # s_rev_level = 1 (dynamic)
    struct.pack_into("<H", sb, 80, 0)                  # s_def_resuid
    struct.pack_into("<H", sb, 82, 0)                  # s_def_resgid
    struct.pack_into("<I", sb, 84, 11)                 # s_first_ino (rev1)
    struct.pack_into("<H", sb, 88, INODE_SIZE)         # s_inode_size (rev1)
    struct.pack_into("<H", sb, 90, 0)                  # s_block_group_nr
    struct.pack_into("<I", sb, 92, 0)                  # s_feature_compat
    struct.pack_into("<I", sb, 96, 0)                  # s_feature_incompat
    struct.pack_into("<I", sb, 100, 0)                 # s_feature_ro_compat
    sb[120:120 + 16] = b"banix-test\x00\x00\x00\x00\x00\x00"
    img[SUPERBLOCK_OFFSET:SUPERBLOCK_OFFSET + BLOCK_SIZE] = sb

    return bytes(img)


# --------------------------------------------------------------------------
# Independent reader, used only for the self-check
# --------------------------------------------------------------------------

def parse(image):
    if image[SUPERBLOCK_OFFSET + 56:SUPERBLOCK_OFFSET + 58] != struct.pack("<H", MAGIC):
        raise BuildError("bad superblock magic")
    def sb_u32(off):
        return struct.unpack_from("<I", image, SUPERBLOCK_OFFSET + off)[0]

    def sb_u16(off):
        return struct.unpack_from("<H", image, SUPERBLOCK_OFFSET + off)[0]

    inodes_count = sb_u32(0)
    blocks_count = sb_u32(4)
    first_data_block = sb_u32(20)
    log_bs = sb_u32(24)
    bpg = sb_u32(32)
    ipg = sb_u32(40)
    magic = sb_u16(56)
    rev = sb_u32(76)
    first_ino = sb_u32(84)

    if magic != MAGIC:
        raise BuildError("bad superblock magic")
    bs = 1024 << log_bs
    isize = sb_u16(88) if rev >= 1 else 128

    bb, ib, it = struct.unpack_from("<III", image, BLK_GDT * bs)

    def read_inode(n):
        off = it * bs + (n - 1) * isize
        mode, uid, size, at, ct, mt, dt, gid, links, blocks, flags = struct.unpack_from(
            "<HHIIIIIHHII", image, off)
        ptrs = struct.unpack_from("<15I", image, off + 40)
        return dict(mode=mode, size=size, links=links, ptrs=ptrs)

    def read_file(ino):
        n = read_inode(ino)
        out = bytearray()
        for p in n["ptrs"][:12]:
            if p == 0:
                break
            out += image[p * bs:(p + 1) * bs]
        ind = n["ptrs"][12]
        if ind:
            ptrs = struct.unpack_from("<%dI" % (bs // 4), image, ind * bs)
            for p in ptrs:
                if p == 0 or len(out) >= n["size"]:
                    break
                out += image[p * bs:(p + 1) * bs]
        return bytes(out[:n["size"]])

    def read_dir(ino):
        data = read_file(ino)
        ents = []
        off = 0
        while off < len(data):
            di, rec, nl, ft = struct.unpack_from("<IHBB", data, off)
            if rec < 8 or off + rec > len(data):
                raise BuildError("bad rec_len %d at %d" % (rec, off))
            if di != 0:
                ents.append((data[off + 8:off + 8 + nl].decode("ascii"), di, ft))
            off += rec
        return ents

    return dict(bs=bs, inodes_count=inodes_count, blocks_count=blocks_count,
                read_inode=read_inode, read_file=read_file, read_dir=read_dir)


def self_check(image):
    fs = parse(image)
    if fs["bs"] != BLOCK_SIZE:
        raise BuildError("block size %d" % fs["bs"])
    if fs["blocks_count"] != BLOCKS_COUNT or fs["inodes_count"] != INODES_COUNT:
        raise BuildError("superblock counts wrong")

    root = fs["read_dir"](INO_ROOT)
    names = [e[0] for e in root]
    want = [".", "..", "hello.txt", "big.bin", "sub"]
    if names != want:
        raise BuildError("root entries %r != %r" % (names, want))

    if fs["read_file"](INO_HELLO) != HELLO:
        raise BuildError("hello.txt content mismatch")
    if fs["read_file"](INO_NESTED) != NESTED:
        raise BuildError("sub/nested.txt content mismatch")
    if fs["read_file"](INO_BIG) != big_payload():
        raise BuildError("big.bin content mismatch (%d bytes read)"
                         % len(fs["read_file"](INO_BIG)))
    if fs["read_inode"](INO_BIG)["size"] != BIG_SIZE:
        raise BuildError("big.bin size field wrong")

    sub = fs["read_dir"](INO_SUB)
    if [e[0] for e in sub] != [".", "..", "nested.txt"]:
        raise BuildError("sub entries wrong: %r" % ([e[0] for e in sub],))

    # the indirect pointer must actually be in use, otherwise big.bin would not
    # have proven anything about the indirect path
    if fs["read_inode"](INO_BIG)["ptrs"][12] == 0:
        raise BuildError("big.bin did not use the single-indirect block")
    return fs


def main():
    ap = argparse.ArgumentParser(
        description="Build a deterministic ext2 test image for Banix phase 5.")
    ap.add_argument("--out", required=True, help="output image path")
    ap.add_argument("--no-verify", action="store_true",
                    help="skip the self-check (debugging only)")
    args = ap.parse_args()

    try:
        image = build()
    except BuildError as e:
        sys.stderr.write("ext2 generation failed: %s\n" % e)
        return 1

    outdir = os.path.dirname(os.path.abspath(args.out))
    if outdir and not os.path.isdir(outdir):
        os.makedirs(outdir, exist_ok=True)
    with open(args.out, "wb") as f:
        f.write(image)

    print("image written: %s (%d bytes, %d x %d-byte blocks, %d inodes)"
          % (args.out, len(image), BLOCKS_COUNT, BLOCK_SIZE, INODES_COUNT))

    if not args.no_verify:
        try:
            self_check(image)
        except BuildError as e:
            try:
                os.remove(args.out)
            except OSError:
                pass
            sys.stderr.write("ext2 self-check FAILED: %s\n" % e)
            sys.stderr.write("removed the bad image: %s\n" % args.out)
            return 1
        print("self-check passed: root = . .. hello.txt big.bin sub; "
              "hello.txt/nested.txt/big.bin (%d bytes, single-indirect) all match"
              % BIG_SIZE)
    return 0


if __name__ == "__main__":
    sys.exit(main())
