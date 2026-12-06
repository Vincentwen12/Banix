#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Banix - generate an MBR + FAT32 (ESP) boot image

Usage:
    python tools/mkimage.py --out build/banix.img --esp build/esp
    python tools/mkimage.py --out build/banix.img --esp build/esp --no-verify

Why this script exists:
    This environment has no xorriso / mkisofs / mtools, and the Windows build of
    limine.exe only supports bios-install / enroll-config, so it cannot create an
    image. A plain MBR + FAT32 image can be written with the standard library
    alone, so we do it here, with a strict self-check attached.

Image layout:
    LBA 0       : MBR partition table (a single 0xEF type ESP partition, starting at LBA 2048)
    LBA 2048 up : FAT32 filesystem (holding EFI/BOOT/BOOTX64.EFI, limine.conf, boot/banix.elf)

Why the self-check is mandatory:
    On FAT, Limine matches names that do not fit in 8.3 **case-sensitively**
    (see the Limine CONFIG.md). The limine.conf extension is 4 characters, so it
    does not fit in 8.3 and must exist as an LFN written exactly in lowercase; if
    it is written as LIMINE~1.CON or Limine.Conf the bootloader cannot find its own
    config, and the only symptom is "stuck at the menu / entry not found", which is
    very hard to localise. So after generating we always read the whole image back
    and assert every item.
"""

import argparse
import os
import struct
import sys

SECTOR = 512

ATTR_READ_ONLY = 0x01
ATTR_HIDDEN = 0x02
ATTR_SYSTEM = 0x04
ATTR_VOLUME_ID = 0x08
ATTR_DIRECTORY = 0x10
ATTR_ARCHIVE = 0x20
ATTR_LFN = 0x0F

FAT_EOC = 0x0FFFFFFF
FAT32_MIN_CLUSTERS = 65525

PART_START = 2048
PART_TYPE_ESP = 0xEF

# Fixed values so that identical input yields a byte-identical image (reproducible)
VOLUME_ID = 0x424E5849           # "BNXI"
VOLUME_LABEL = b"BANIX      "    # 11 bytes
FS_TYPE = b"FAT32   "            # 8 bytes
OEM_NAME = b"BANIX   "           # 8 bytes
DISK_SIGNATURE = 0x424E5849

# Critical paths: these two copies of the config must be byte-identical
CONF_PRIMARY = "EFI/BOOT/limine.conf"
CONF_FALLBACK = "limine.conf"


# --------------------------------------------------------------------------
# FAT name helpers
# --------------------------------------------------------------------------

def short_name_checksum(base8: bytes, ext3: bytes) -> int:
    """FAT short-name checksum; LFN entries use it to bind long name to short name."""
    s = 0
    for ch in base8 + ext3:
        s = (((s & 1) << 7) + (s >> 1) + ch) & 0xFF
    return s


def split_83(short: str):
    """'LIMINE~1.CON' -> ('LIMINE~1', 'CON')"""
    base, dot, ext = short.rpartition(".")
    if not dot:
        return short, ""
    return base, ext


def fits_83(name: str) -> bool:
    stem, _, ext = name.rpartition(".")
    if not _:
        stem, ext = name, ""
    return len(stem) <= 8 and len(ext) <= 3 and stem != ""


def make_short_name(name: str, used: set):
    """Generate a unique 8.3 short name for a long name (pure ASCII uppercase)."""
    stem, _, ext = name.rpartition(".")
    if not _:
        stem, ext = name, ""
    up_stem, up_ext = stem.upper(), ext.upper()

    if fits_83(name) and up_stem and all(c.isalnum() or c in "_-.$~!#%&'()@^`{}" for c in up_stem):
        cand = up_stem + ("." + up_ext if up_ext else "")
        if cand not in used:
            used.add(cand)
            return cand

    # Does not fit in 8.3 (e.g. limine.conf's 4-character extension) -> XXXXXX~N.EXT alias
    safe = "".join(c if (c.isalnum() or c in "_-") else "_" for c in up_stem)
    safe = (safe[:6] or "FILE").ljust(6, "_")
    n = 1
    while True:
        cand = "%s~%d" % (safe, n) + ("." + up_ext[:3] if up_ext else "")
        if cand not in used:
            used.add(cand)
            return cand
        n += 1


def lfn_entries(long_name: str, short_name: str) -> bytes:
    """Build the LFN entry sequence: physical order is highest ordinal first,
    immediately followed by the short-name entry."""
    base8, ext3 = split_83(short_name)
    checksum = short_name_checksum(base8.ljust(8)[:8].encode("ascii"),
                                  ext3.ljust(3)[:3].encode("ascii"))

    units = [ord(ch) for ch in long_name]
    units.append(0x0000)                       # terminator
    while len(units) % 13 != 0:
        units.append(0xFFFF)                   # padding
    total = len(units) // 13

    out = bytearray()
    for seq in range(total, 0, -1):
        chunk = units[(seq - 1) * 13: seq * 13]
        e = bytearray(32)
        e[0] = seq | (0x40 if seq == total else 0)   # last entry (highest ordinal) gets 0x40
        e[11] = ATTR_LFN
        e[12] = 0                                    # must be 0
        e[13] = checksum
        for i in range(5):
            struct.pack_into("<H", e, 1 + i * 2, chunk[i])
        for i in range(6):
            struct.pack_into("<H", e, 14 + i * 2, chunk[5 + i])
        struct.pack_into("<H", e, 26, 0)             # low word of short name's first cluster must be 0
        for i in range(2):
            struct.pack_into("<H", e, 28 + i * 2, chunk[11 + i])
        out += e
    return bytes(out)


def short_entry(short_name: str, attr: int, cluster: int, size: int, with_lfn: bool) -> bytes:
    base8, ext3 = split_83(short_name)
    e = bytearray(32)
    e[0:8] = base8.ljust(8)[:8].encode("ascii")
    e[8:11] = ext3.ljust(3)[:3].encode("ascii")
    e[11] = attr
    # The NT case flags are only used when there is no LFN; with an LFN the case
    # is decided entirely by the LFN.
    e[12] = 0x00 if with_lfn else 0x18
    # Leave every timestamp at 0: keeps the image reproducible (does not vary with build time)
    struct.pack_into("<H", e, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", e, 26, cluster & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return bytes(e)


def lba_to_chs(lba: int, heads: int = 255, spt: int = 63) -> bytes:
    c = lba // (heads * spt)
    h = (lba // spt) % heads
    s = (lba % spt) + 1
    if c > 1023:
        c, h, s = 1023, 255, 63
    return bytes([h & 0xFF, ((c >> 2) & 0xC0) | (s & 0x3F), c & 0xFF])


# --------------------------------------------------------------------------
# Image construction
# --------------------------------------------------------------------------

class Directory:
    def __init__(self, cluster: int):
        self.cluster = cluster
        self.entries = []      # (name, attr, cluster, size)


class Fat32Image:
    def __init__(self, size_mb: int, part_start: int = PART_START,
                 reserved: int = 32, nfats: int = 2, spc: int = 1):
        self.part_start = part_start
        self.reserved = reserved
        self.nfats = nfats
        self.spc = spc

        self.total_sectors = size_mb * 1024 * 1024 // SECTOR
        self.part_sectors = self.total_sectors - part_start
        if self.part_sectors <= 0:
            raise RuntimeError("image too small: %d MiB" % size_mb)

        # Solve for the FAT size iteratively until the FAT itself covers every cluster
        fat_size = 1
        while True:
            data_sectors = self.part_sectors - reserved - nfats * fat_size
            clusters = data_sectors // spc
            need = ((clusters + 2) * 4 + SECTOR - 1) // SECTOR
            if need <= fat_size:
                break
            fat_size = need
        self.fat_size = fat_size
        self.cluster_count = (self.part_sectors - reserved - nfats * fat_size) // spc

        # Hard requirement for FAT32: the cluster count must be >= 65525, otherwise use FAT16
        if self.cluster_count < FAT32_MIN_CLUSTERS:
            raise RuntimeError(
                "FAT32 requires at least %d clusters, but there are only %d. "
                "Increase --size-mb."
                % (FAT32_MIN_CLUSTERS, self.cluster_count))

        self.fat = [0] * (self.cluster_count + 2)
        self.fat[0] = 0x0FFFFFF8
        self.fat[1] = 0x0FFFFFFF
        self.fat[2] = FAT_EOC          # cluster 2 is always the root directory
        self.next_free = 3
        self.dirs = []                 # every directory node, written out at the end

        self.image = bytearray(self.total_sectors * SECTOR)
        self._write_boot_sector()
        self._write_mbr()

    # ---------- low level ----------
    def cluster_lba(self, cluster: int) -> int:
        return (self.part_start + self.reserved + self.nfats * self.fat_size
                + (cluster - 2) * self.spc)

    def _put(self, lba: int, data: bytes):
        off = lba * SECTOR
        self.image[off:off + len(data)] = data

    def _alloc(self, count: int):
        """Allocate one contiguous run of clusters; return the list of cluster numbers."""
        if count == 0:
            return []
        clusters = list(range(self.next_free, self.next_free + count))
        if clusters[-1] > self.cluster_count + 1:
            raise RuntimeError("not enough space in the image, %d clusters needed" % count)
        for i, c in enumerate(clusters):
            self.fat[c] = clusters[i + 1] if i + 1 < len(clusters) else FAT_EOC
        self.next_free += count
        return clusters

    def _write_chain(self, clusters, data: bytes):
        per = self.spc * SECTOR
        for i, c in enumerate(clusters):
            chunk = data[i * per:(i + 1) * per]
            if len(chunk) < per:
                chunk += b"\x00" * (per - len(chunk))
            self._put(self.cluster_lba(c), chunk)

    # ---------- metadata ----------
    def _write_boot_sector(self):
        bs = bytearray(SECTOR)
        bs[0:3] = b"\xEB\x58\x90"              # jmp + nop
        bs[3:11] = OEM_NAME
        struct.pack_into("<H", bs, 11, SECTOR)                 # BytsPerSec
        bs[13] = self.spc                                      # SecPerClus
        struct.pack_into("<H", bs, 14, self.reserved)          # RsvdSecCnt
        bs[16] = self.nfats                                    # NumFATs
        struct.pack_into("<H", bs, 17, 0)                      # RootEntCnt: must be 0 for FAT32
        struct.pack_into("<H", bs, 19, 0)                      # TotSec16: must be 0 for FAT32
        bs[21] = 0xF8                                          # Media
        struct.pack_into("<H", bs, 22, 0)                      # FATSz16: must be 0 for FAT32
        struct.pack_into("<H", bs, 24, 63)                     # SecPerTrk
        struct.pack_into("<H", bs, 26, 255)                    # NumHeads
        struct.pack_into("<I", bs, 28, self.part_start)        # HiddSec
        struct.pack_into("<I", bs, 32, self.part_sectors)      # TotSec32
        struct.pack_into("<I", bs, 36, self.fat_size)          # FATSz32
        struct.pack_into("<H", bs, 40, 0)                      # ExtFlags
        struct.pack_into("<H", bs, 42, 0)                      # FSVer
        struct.pack_into("<I", bs, 44, 2)                      # RootClus
        struct.pack_into("<H", bs, 48, 1)                      # FSInfo
        struct.pack_into("<H", bs, 50, 6)                      # BkBootSec
        bs[64] = 0x80                                          # DrvNum
        bs[66] = 0x29                                          # BootSig
        struct.pack_into("<I", bs, 67, VOLUME_ID)              # VolID
        bs[71:82] = VOLUME_LABEL
        bs[82:90] = FS_TYPE
        bs[510:512] = b"\x55\xAA"
        self.boot_sector = bytes(bs)

        # Write the boot sector at the partition start, plus a backup copy (BkBootSec = 6)
        self._put(self.part_start, self.boot_sector)
        self._put(self.part_start + 6, self.boot_sector)

    def _write_fsinfo(self):
        """Written after all allocation is done, so free_count / next_free are real values."""
        fi = bytearray(SECTOR)
        struct.pack_into("<I", fi, 0, 0x41615252)              # lead signature
        struct.pack_into("<I", fi, 484, 0x61417272)            # structure signature
        used = self.next_free - 2                              # clusters 2..next_free-1 are used
        struct.pack_into("<I", fi, 488, self.cluster_count - used)   # free cluster count
        struct.pack_into("<I", fi, 492, self.next_free)        # next allocatable cluster
        fi[508:512] = b"\x00\x00\x55\xAA"
        self._put(self.part_start + 1, bytes(fi))
        self._put(self.part_start + 7, bytes(fi))              # backup FSInfo

    def _write_mbr(self):
        mbr = bytearray(SECTOR)
        struct.pack_into("<I", mbr, 440, DISK_SIGNATURE)
        e = 0x1BE
        mbr[e] = 0x80                                          # active partition
        mbr[e + 1:e + 4] = lba_to_chs(self.part_start)         # start CHS
        mbr[e + 4] = PART_TYPE_ESP
        mbr[e + 5:e + 8] = lba_to_chs(self.part_start + self.part_sectors - 1)
        struct.pack_into("<I", mbr, e + 8, self.part_start)
        struct.pack_into("<I", mbr, e + 12, self.part_sectors)
        mbr[510:512] = b"\x55\xAA"
        self._put(0, bytes(mbr))

    # ---------- directories and files ----------
    def make_dir(self, parent: Directory, name: str) -> Directory:
        cluster = self._alloc(1)[0]
        parent.entries.append((name, ATTR_DIRECTORY, cluster, 0))
        node = Directory(cluster)
        self.dirs.append(node)
        return node

    def add_file(self, parent: Directory, name: str, data: bytes):
        per = self.spc * SECTOR
        clusters = self._alloc((len(data) + per - 1) // per)
        if clusters:
            self._write_chain(clusters, data)
        parent.entries.append((name, ATTR_ARCHIVE, clusters[0] if clusters else 0, len(data)))

    def _serialize_dir(self, node: Directory) -> bytes:
        used_short = set()
        out = bytearray()
        for name, attr, cluster, size in sorted(node.entries, key=lambda t: t[0].upper()):
            short = make_short_name(name, used_short)
            # Two cases need an LFN: the name does not fit in 8.3, or the original
            # spelling differs from the uppercase 8.3 form (preserve case)
            base8, ext3 = split_83(short)
            short_display = base8 + ("." + ext3 if ext3 else "")
            need_lfn = (not fits_83(name)) or (name != short_display)
            if need_lfn:
                out += lfn_entries(name, short)
            out += short_entry(short, attr, cluster, size, need_lfn)

        per = self.spc * SECTOR
        if len(out) > per:
            raise RuntimeError(
                "directory entries exceed one cluster (%d > %d bytes). Increase the "
                "cluster size or reduce the number of files in that directory."
                % (len(out), per))
        out += b"\x00" * (per - len(out))
        return bytes(out)

    def finalize(self, root: Directory):
        self._put(self.cluster_lba(2), self._serialize_dir(root))
        for node in self.dirs:
            self._put(self.cluster_lba(node.cluster), self._serialize_dir(node))

        fat_bytes = bytearray(self.fat_size * SECTOR)
        for i, v in enumerate(self.fat):
            off = i * 4
            if off + 4 > len(fat_bytes):
                break
            struct.pack_into("<I", fat_bytes, off, v & 0x0FFFFFFF)
        for n in range(self.nfats):
            self._put(self.part_start + self.reserved + n * self.fat_size, bytes(fat_bytes))

        self._write_fsinfo()

    def save(self, path: str):
        with open(path, "wb") as f:
            f.write(self.image)


def populate(img: Fat32Image, esp_root: str) -> Directory:
    """Write the host ESP directory tree into the image; return the root directory node."""
    root = Directory(2)

    def walk(host: str, node: Directory):
        for item in sorted(os.listdir(host)):
            hp = os.path.join(host, item)
            if os.path.isdir(hp):
                walk(hp, img.make_dir(node, item))
            else:
                with open(hp, "rb") as f:
                    img.add_file(node, item, f.read())

    walk(esp_root, root)
    return root


# --------------------------------------------------------------------------
# Self-check: read the image back and assert independently
# --------------------------------------------------------------------------

class Reader:
    """Read FAT32 out of the image byte stream for the self-check (fully
    independent of the write path)."""

    def __init__(self, data: bytes, img: Fat32Image):
        self.d = data
        self.img = img
        ps = img.part_start
        self.part_start = ps
        self.byts = struct.unpack_from("<H", data, ps * SECTOR + 11)[0]
        self.spc = data[ps * SECTOR + 13]
        self.rsvd = struct.unpack_from("<H", data, ps * SECTOR + 14)[0]
        self.nfats = data[ps * SECTOR + 16]
        self.fatsz = struct.unpack_from("<I", data, ps * SECTOR + 36)[0]
        self.root_clus = struct.unpack_from("<I", data, ps * SECTOR + 44)[0]

    def cluster_lba(self, c: int) -> int:
        return self.part_start + self.rsvd + self.nfats * self.fatsz + (c - 2) * self.spc

    def read_cluster(self, c: int) -> bytes:
        off = self.cluster_lba(c) * SECTOR
        return self.d[off:off + self.spc * SECTOR]

    def fat_entry(self, c: int) -> int:
        off = (self.part_start + self.rsvd) * SECTOR + c * 4
        return struct.unpack_from("<I", self.d, off)[0] & 0x0FFFFFFF

    def read_file(self, first: int, size: int) -> bytes:
        """Read the file contents along the FAT chain; also validate that the chain is intact."""
        out = bytearray()
        c = first
        guard = 0
        while c >= 2 and len(out) < size:
            out += self.read_cluster(c)
            nxt = self.fat_entry(c)
            if nxt == 0:
                raise RuntimeError("cluster chain ends early at %d (next=0)" % c)
            if nxt >= 0x0FFFFFF8:
                break
            c = nxt
            guard += 1
            if guard > self.img.cluster_count + 2:
                raise RuntimeError("cluster chain contains a loop")
        return bytes(out[:size])

    def list_dir(self, cluster: int):
        """Return [(display name, attr, cluster, size)]; the display name prefers the LFN."""
        per = self.spc * SECTOR
        out = []
        pending = {}
        data = self.read_cluster(cluster)
        for i in range(0, len(data), 32):
            e = data[i:i + 32]
            if e[0] == 0x00:
                break
            if e[0] == 0xE5:
                pending = {}
                continue
            if e[11] == ATTR_LFN:
                seq = e[0] & 0x3F
                units = []
                for off, cnt in ((1, 5), (14, 6), (28, 2)):
                    for j in range(cnt):
                        units.append(struct.unpack_from("<H", e, off + j * 2)[0])
                pending[seq] = units
                continue
            base = e[0:8].decode("ascii", "replace").rstrip()
            ext = e[8:11].decode("ascii", "replace").rstrip()
            short = base + ("." + ext if ext else "")
            clus = ((struct.unpack_from("<H", e, 20)[0] << 16)
                    | struct.unpack_from("<H", e, 26)[0])
            size = struct.unpack_from("<I", e, 28)[0]
            if pending:
                units = []
                for s in sorted(pending):
                    units.extend(pending[s])
                chars = []
                for u in units:
                    if u == 0x0000:
                        break
                    if u == 0xFFFF:
                        continue
                    chars.append(chr(u))
                out.append(("".join(chars), e[11], clus, size))
                pending = {}
            else:
                out.append((short, e[11], clus, size))
        return out

    def resolve(self, path: str):
        """'/EFI/BOOT/BOOTX64.EFI' -> (name, attr, cluster, size), or None.
        Match by the rules FAT has in Limine's eyes: 8.3 names are
        case-insensitive, long names are case-sensitive."""
        parts = [p for p in path.split("/") if p]
        clus = self.root_clus
        entry = None
        for idx, part in enumerate(parts):
            entries = self.list_dir(clus)
            hit = None
            for name, attr, c, size in entries:
                # Align with real FAT semantics: if the name fits in 8.3 ignore
                # case, otherwise match exactly
                if fits_83(part):
                    if name.upper() == part.upper():
                        hit = (name, attr, c, size)
                        break
                else:
                    if name == part:
                        hit = (name, attr, c, size)
                        break
            if hit is None:
                return None
            entry = hit
            if idx < len(parts) - 1:
                if hit[1] != ATTR_DIRECTORY:
                    return None
                clus = hit[2]
        return entry


def walk_host(esp_root: str):
    """Host ESP directory tree -> {'/EFI/BOOT/BOOTX64.EFI': size}"""
    result = {}
    for dirpath, _dn, filenames in os.walk(esp_root):
        rel = os.path.relpath(dirpath, esp_root).replace(os.sep, "/")
        prefix = "" if rel == "." else "/" + rel
        for name in filenames:
            result[(prefix + "/" + name)] = os.path.getsize(os.path.join(dirpath, name))
    return result


def verify(path: str, img: Fat32Image, esp_root: str):
    errors = []
    if not os.path.exists(path):
        return ["image file does not exist: %s" % path]

    with open(path, "rb") as f:
        data = f.read()

    if len(data) != img.total_sectors * SECTOR:
        errors.append("image size %d, expected %d" % (len(data), img.total_sectors * SECTOR))

    r = Reader(data, img)
    ps = img.part_start

    # ---- MBR ----
    mbr = data[0:SECTOR]
    if mbr[510:512] != b"\x55\xAA":
        errors.append("MBR is missing the 0x55AA signature")
    ent = mbr[0x1BE:0x1BE + 16]
    if ent[4] != PART_TYPE_ESP:
        errors.append("MBR partition type 0x%02X, expected 0x%02X" % (ent[4], PART_TYPE_ESP))
    if struct.unpack_from("<I", ent, 8)[0] != img.part_start:
        errors.append("MBR partition start LBA mismatch")
    if struct.unpack_from("<I", ent, 12)[0] != img.part_sectors:
        errors.append("MBR partition length mismatch")

    # ---- BPB ----
    bpb = data[ps * SECTOR:(ps + 1) * SECTOR]

    def u16(o):
        return struct.unpack_from("<H", bpb, o)[0]

    def u32(o):
        return struct.unpack_from("<I", bpb, o)[0]

    checks = [
        ("jump instruction", bpb[0:3] == b"\xEB\x58\x90"),
        ("BytsPerSec", u16(11) == SECTOR),
        ("SecPerClus", bpb[13] == img.spc),
        ("RsvdSecCnt", u16(14) == img.reserved),
        ("NumFATs", bpb[16] == img.nfats),
        ("RootEntCnt must be 0", u16(17) == 0),
        ("TotSec16 must be 0", u16(19) == 0),
        ("FATSz16 must be 0", u16(22) == 0),
        ("HiddSec == partition start", u32(28) == img.part_start),
        ("TotSec32 == partition sector count", u32(32) == img.part_sectors),
        ("FATSz32 != 0 (FAT32 criterion)", u32(36) != 0),
        ("FATSz32 == computed value", u32(36) == img.fat_size),
        ("RootClus == 2", u32(44) == 2),
        ("FSInfo == 1", u16(48) == 1),
        ("BkBootSec == 6", u16(50) == 6),
        ("volume label", bpb[71:82] == VOLUME_LABEL),
        ("filesystem type", bpb[82:90] == FS_TYPE),
        ("boot sector signature", bpb[510:512] == b"\x55\xAA"),
        ("backup boot sector matches", data[(ps + 6) * SECTOR:(ps + 7) * SECTOR] == bpb),
        ("FSInfo backup matches", data[(ps + 1) * SECTOR:(ps + 2) * SECTOR]
                                  == data[(ps + 7) * SECTOR:(ps + 8) * SECTOR]),
    ]
    for name, ok in checks:
        if not ok:
            errors.append("BPB / boot area self-check failed: %s" % name)

    # ---- FAT ----
    fat_off = (ps + img.reserved) * SECTOR
    f0, f1, f2 = struct.unpack_from("<III", data, fat_off)
    if f0 & 0x0FFFFFFF != 0x0FFFFFF8:
        errors.append("FAT[0] = 0x%08X, expected 0x0FFFFFF8" % f0)
    if f1 & 0x0FFFFFFF != 0x0FFFFFFF:
        errors.append("FAT[1] = 0x%08X, expected 0x0FFFFFFF" % f1)
    if f2 & 0x0FFFFFFF != FAT_EOC:
        errors.append("FAT[2] (root directory) is not marked end-of-chain")
    nbytes = img.fat_size * SECTOR
    if data[fat_off:fat_off + nbytes] != data[fat_off + nbytes:fat_off + 2 * nbytes]:
        errors.append("the two FAT copies differ")

    # ---- directory tree: every host file must exist with a matching size ----
    expected = walk_host(esp_root)
    for img_path, host_size in sorted(expected.items()):
        got = r.resolve(img_path)
        if got is None:
            errors.append("not found in the image: %s" % img_path)
            continue
        if got[3] != host_size:
            errors.append("size of %s in the image is %d, expected %d"
                          % (img_path, got[3], host_size))

    # ---- critical: limine.conf must exist as an exactly-lowercase long name ----
    conf_entries = [n for n, a, c, s in r.list_dir(r.root_clus)
                    if n.lower() == "limine.conf"]
    if "limine.conf" not in conf_entries:
        errors.append("the root directory has no exactly-lowercase limine.conf LFN "
                      "(actual: %s). Limine matches non-8.3 names case-sensitively on "
                      "FAT, so it must be lowercase character for character."
                      % conf_entries)

    # ---- critical: the two limine.conf copies must be byte-identical ----
    a = r.resolve(CONF_PRIMARY)
    b = r.resolve(CONF_FALLBACK)
    if a is None or b is None:
        errors.append("the two limine.conf copies do not both exist (%s=%s, %s=%s)"
                      % (CONF_PRIMARY, a is not None, CONF_FALLBACK, b is not None))
    else:
        da = r.read_file(a[2], a[3])
        db = r.read_file(b[2], b[3])
        if da != db:
            errors.append("the two limine.conf copies differ (sizes %d vs %d)"
                          % (len(da), len(db)))
        if len(da) == 0:
            errors.append("limine.conf is empty")

    # ---- per-file content comparison (not just size) ----
    for img_path, _size in sorted(expected.items()):
        got = r.resolve(img_path)
        if got is None or got[1] == ATTR_DIRECTORY:
            continue
        host_path = os.path.join(esp_root, img_path.lstrip("/").replace("/", os.sep))
        with open(host_path, "rb") as f:
            want = f.read()
        have = r.read_file(got[2], got[3])
        if have != want:
            errors.append("contents of %s in the image differ from the host" % img_path)

    return errors


def main():
    ap = argparse.ArgumentParser(description="Generate Banix's MBR + FAT32 boot image")
    ap.add_argument("--out", required=True, help="output image path")
    ap.add_argument("--esp", required=True, help="ESP directory (its content tree is written into the image)")
    ap.add_argument("--size-mb", type=int, default=64, help="image size in MiB (default 64)")
    ap.add_argument("--no-verify", action="store_true", help="skip the read-back self-check")
    args = ap.parse_args()

    if not os.path.isdir(args.esp):
        print("ESP directory does not exist: %s" % args.esp, file=sys.stderr)
        return 1

    try:
        img = Fat32Image(args.size_mb)
        root = populate(img, args.esp)
        img.finalize(root)
    except RuntimeError as e:
        print("generation failed: %s" % e, file=sys.stderr)
        return 1

    img.save(args.out)
    print("image written: %s (%d MiB, %d clusters, FAT %d sectors, %d clusters used)"
          % (args.out, args.size_mb, img.cluster_count, img.fat_size, img.next_free - 2))

    if args.no_verify:
        return 0

    errors = verify(args.out, img, args.esp)
    if errors:
        print("image self-check FAILED:", file=sys.stderr)
        for e in errors:
            print("  - %s" % e, file=sys.stderr)
        try:
            os.remove(args.out)
            print("removed the corrupt image: %s" % args.out, file=sys.stderr)
        except OSError:
            pass
        return 1

    print("image self-check passed: MBR / FAT32 BPB / both FATs / directory tree / "
          "file contents / both limine.conf copies all match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
