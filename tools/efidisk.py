#!/usr/bin/env python3
"""efidisk.py IMAGE DISK: a disk that UEFI firmware starts IMAGE from (the PLAT=hz image:
src/efi.s), as small as it may be.

DISK is written whole, as a raw disk of 512-byte sectors: a protective MBR, a GPT (and its
copy at the end), and from 1 MiB on one EFI system partition, a FAT file system that holds
IMAGE as EFI/BOOT/BOOTAA64.EFI, which is what firmware starts from a disk nobody told it
about, and nothing else: a cluster is a sector, two FATs, a root directory of one sector.
What kind of FAT it is the number of clusters says, as it does to whoever reads it: FAT12
below 4085 (the image with a small site), FAT16 below 65525, FAT32 from there on (an
image of 32 MiB and more). The same IMAGE gives the same DISK, byte for byte: the GUIDs
and the volume's number are made of its hash, and every date is 1980-01-01.
Checked by `sgdisk -v DISK`, and `fsck.vfat -n` of the partition (dd skip=2048), and by
AAVMF in QEMU (EFI=1 tools/run-hz.sh). Written to a larger disk (tools/hz.sh disk), the
GPT's copy is not at that disk's end: firmware finds it where the first one says.
"""
import hashlib
import os
import struct
import sys
import uuid
import zlib

SEC = 512
START = 2048                               # the partition's first sector: 1 MiB
ESP = uuid.UUID("C12A7328-F81F-11D2-BA4B-00A0C93EC93B")


def fat(data, ident):
    """The file system's sectors."""
    need = -(-len(data) // SEC)
    n = need + 2                           # clusters: the two directories, the file
    # (16 clusters' distance from where the kind changes: not every reader counts alike)
    bits = 12 if n <= 4085 - 17 else 16 if n <= 65525 - 17 else 32
    n = max(n + (bits == 32), {12: 0, 16: 4085 + 16, 32: 65525 + 16}[bits])
    reserved, rootsecs = (32, 0) if bits == 32 else (1, 1)
    fatsecs = -(-(n + 2) * bits // 8 // SEC)
    total = reserved + 2 * fatsecs + rootsecs + n
    first = 2 + (bits == 32)               # the first cluster behind the root directory
    efi, boot, file = first, first + 1, first + 2

    def entry(name, attr, cluster, size=0):
        return struct.pack("<11sB6xHHHHHI", name, attr, 0x21, cluster >> 16, 0, 0x21, cluster & 0xffff, size)

    root = entry(b"EFI        ", 0x10, efi)
    dirs = [entry(b".          ", 0x10, efi) + entry(b"..         ", 0x10, 0) + entry(b"BOOT       ", 0x10, boot),
            entry(b".          ", 0x10, boot) + entry(b"..         ", 0x10, efi)
            + entry(b"BOOTAA64EFI", 0x20, file, len(data))]
    end = (1 << min(bits, 28)) - 1         # a chain's end
    chain = [end - 0xff + 0xf8, end] + [end] * (first - 2) + [end, end]
    chain += list(range(file + 1, file + need)) + [end]
    if bits == 12:
        chain += [0] * (len(chain) & 1)
        table = b"".join(struct.pack("<I", a | b << 12)[:3] for a, b in zip(chain[::2], chain[1::2]))
    else:
        table = struct.pack("<%d%s" % (len(chain), "H" if bits == 16 else "I"), *chain)
    # (FAT12 with an odd number of entries: the pair's last byte, of the entry that is not there, is one too many)
    table = table[:fatsecs * SEC].ljust(fatsecs * SEC, b"\0")

    small = total < 65536 and bits != 32
    bpb = struct.pack("<3s8sHBHBHHBHHHII", b"\xeb\x3c\x90" if bits != 32 else b"\xeb\x58\x90", b"k15-arm ", SEC, 1,
                      reserved, 2, 16 * rootsecs, total if small else 0, 0xf8, fatsecs if bits != 32 else 0, 63, 255,
                      START, 0 if small else total)
    if bits == 32:
        bpb += struct.pack("<IHHIHH12x", fatsecs, 0, 0, 2, 1, 6)
    bpb += struct.pack("<BBB4s11s8s", 0x80, 0, 0x29, ident, b"NO NAME    ", b"FAT%d   " % bits)
    head = bpb.ljust(SEC - 2, b"\0") + b"\x55\xaa"
    if bits == 32:
        free = n + 2 - len(chain)
        info = struct.pack("<I480xIII12xI", 0x41615252, 0x61417272, free, len(chain) if free else 0xffffffff, 0xaa550000)
        head = (head + info).ljust(6 * SEC, b"\0") + head + info
    head = head.ljust(reserved * SEC, b"\0")
    body = b"".join(d.ljust(SEC, b"\0") for d in ([root] if bits == 32 else []) + dirs) + data
    out = head + table * 2 + (root.ljust(SEC, b"\0") if bits != 32 else b"") + body
    return out.ljust(total * SEC, b"\0")


def gpt(part, ident):
    """The disk: the partition, and the tables in front of it and behind it."""
    last = START + len(part) // SEC + 33 - 1                   # the disk's last sector
    entries = struct.pack("<16s16sQQQ72s", ESP.bytes_le, ident[16:32], START, START + len(part) // SEC - 1, 0,
                          "EFI system partition".encode("utf-16-le")).ljust(128 * 128, b"\0")

    def header(me, other, table):
        h = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x10000, 92, 0, 0, me, other, 34, last - 33, ident[:16],
                        table, 128, 128, zlib.crc32(entries))
        return (h[:16] + struct.pack("<I", zlib.crc32(h)) + h[20:]).ljust(SEC, b"\0")

    mbr = struct.pack("<446xB3sB3sII48x2s", 0, b"\0\x02\0", 0xee, b"\xff\xff\xff", 1, min(last, 0xffffffff), b"\x55\xaa")
    front = mbr + header(1, last, 2) + entries
    return front.ljust(START * SEC, b"\0") + part + entries + header(last, 1, last - 32)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    image = open(sys.argv[1], "rb").read()
    ident = hashlib.sha256(image).digest()
    ident = uuid.UUID(bytes=ident[:16], version=4).bytes_le + uuid.UUID(bytes=ident[16:], version=4).bytes_le
    disk = gpt(fat(image, ident[28:32]), ident)
    # (the disk holds the image, and with it the private key: for its owner's eyes only, from
    # the moment it is made, and if it was there before)
    fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(disk)
    print("%s: %d bytes, %s as EFI/BOOT/BOOTAA64.EFI" % (sys.argv[2], len(disk), sys.argv[1]))
