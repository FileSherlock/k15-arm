#!/usr/bin/env python3
"""mkimage.py SYSTEM GEN IMAGE [-4 IPV4] [-6 IPV6]: an image of a system and a site.
mkimage.py verify SYSTEM IMAGE: that IMAGE is SYSTEM and what this would put behind it.
mkimage.py shipped NAME SYSTEM: that SYSTEM is what make systems ships as NAME (hz-dhcp, ...).

SYSTEM is a k15-arm system (make system: $(B)/system.bin; make systems: one for each
variant), the same bytes for every site, certificate and address. GEN is where k15's
tools/gen.py and tools/pack.py wrote (gen.inc, regs.inc, site.bin, site.inc; make: $(B)/k15).
IMAGE is SYSTEM, and behind its last byte (DESC) the image's own part, all of it read-only
data that start.s moves into a block that is never executed:

    DESC +   0  the descriptor (DSIZE bytes, little-endian; src/os.s: D_...)
           +80  KEY: our key d, times R mod n (gen.py's regs.inc: EDC's third 32 bytes)
          +112  EECERT: EncryptedExtensions + Certificate as they are sent (gen.inc)
                zeros up to a multiple of 8, then the site (site.bin: tools/pack.py)

Nothing else of SYSTEM changes, but for an image that is an EFI application too (PLAT=hz):
its PE header's SizeOfRawData, the file's length less the first page.

SYSTEM's last 16 bytes (SYSID, src/os.s) say which system it is: the descriptor's version,
the variant (an IPv4 address of its own, or DHCP; an IPv6 address, or none), pack.py's
ETag place, where robase is, and RAMSZ. The image is made only of what they promise: an
address for a system that wants one, and none for one that does not; a chain and a site
that fit. This file is the reference for k15-studio's port, which makes the same bytes.

`verify` (check(); make() runs it on what it made, and tools/made.py on what it describes)
follows every number of the image's that the system reads through, as k15's does, and refuses
an image unless each leads inside the part it is meant to: port 80's answer, every response
(and its head), every path's record, the responses a request can get (the forms a response's
flags name, and the 304s behind them, whose ETag is read where SYSID says) inside the site; the
path table with an empty place (the walk ends there). EECERT must be as gen.py makes it, its
first certificate for the key (unless the key is zeros: KEYLESS=1, an image to compare with
that cannot sign). tools/verifytest.py tries 24 ways (`make test`).

The image holds the private key: it is written for its owner's eyes only (0600).
"""
import ipaddress
import os
import re
import struct
import sys

MAGIC, DVER = b"k15a", 1
SYSID = struct.Struct("<4sBBBBII")      # magic, version, VFLAGS, ETAG_AT, ETAG_LEN, DESC - robase, RAMSZ
F_OURIP, F_OURIP6, F_HZ, F_VIRT, F_CRYPTO, F_TSO, F_TEST, F_DEBUG = (1 << i for i in range(8))

# The descriptor, version 1 (src/os.s: D_...). Fields in order; "x": zeros.
FIELDS = [("ROLAST", "I"), ("BSSOFF", "I"), ("OURIP", "I"), ("EECERT_LEN", "I"), ("IP6", "16s"),
          ("SITE_OFF", "I"), ("SITE_LEN", "I"), ("PT_MASK", "I"), ("AT_OFF", "I"), ("P80_OFF", "I"),
          ("P80_LEN", "I"), ("OBMAX_DIV_P80", "I"), ("P80_ROOM", "I"), ("A_404", "H"), ("A_405", "H"),
          ("A_400", "H"), ("IP6S", "H"), ("HS_SHIFT", "B"), ("", "7x")]
DESC = struct.Struct("<" + "".join(f for _, f in FIELDS))
NAMES = [n for n, _ in FIELDS if n]
DESC_AT = {n: struct.calcsize("<" + "".join(f for _, f in FIELDS[:i])) for i, (n, _) in enumerate(FIELDS) if n}
D_KEY, D_EECERT = 80, 112
assert DESC.size == D_KEY

# What the system is made for (src/os.s checks that these are its own).
OBMAX = 0x40000                         # the answer to a packet is built in so many bytes (OB). What
                                        # port 80 says may be OBMAX - 1 bytes at most: tcp.s finds how
                                        # much is built in the low 18 bits of its end, where OBMAX would
                                        # be 0. (k15's pack.py takes up to OBMAX itself: the one length
                                        # it packs that this tool refuses.)
CHMAX = 4080                            # a ClientHello's bytes at most
TRANSCRIPT = 0x10000                    # the handshake's transcript (TR)
BLOCK = 0x200000                        # start.s, from BASE: the code's block, the data's blocks,
BSS_TO_TABLES = 6 * BLOCK               # four BSS, the card's and the page tables' (x28 to x20: 12 MiB),
MIN_TABLES = BLOCK                      # then the table space up to RAMSZ: 2 MiB of it at least
EE = bytes.fromhex("080000020000")      # EncryptedExtensions, empty: what EECERT begins with (gen.py)
NRESP = 0x7FFF                          # responses at most (bit 15 of C_AS: only the head; pack.py's limit)
N256 = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551   # P-256's n
R = 1 << 256                            # the key is stored as d R mod n (k15's tools/ec.py: Montgomery form)


def die(msg):
    sys.exit("mkimage.py: " + msg)


def sysid(system):
    """What SYSTEM's last 16 bytes say: a dict, or exit."""
    if len(system) < 0x1000 or len(system) % 8:
        die("that is no k15-arm system (its length)")
    magic, ver, flags, etag_at, etag_len, desc_ro, ramsz = SYSID.unpack_from(system, len(system) - SYSID.size)
    if magic != MAGIC:
        die("that is no k15-arm system (no SYSID at its end)")
    if ver != DVER:
        die("the system's descriptor is version %d, this tool's %d: a mkimage.py of the same commit" % (ver, DVER))
    return dict(flags=flags, etag_at=etag_at, etag_len=etag_len, robase=len(system) - desc_ro, ramsz=ramsz)


def variant(flags):
    """A system's name as `make systems` gives it (and what else it was made with)."""
    plat = "hz" if flags & F_HZ else "virt" if flags & F_VIRT else "rpi4"
    name = "%s-%s%s" % (plat, "fixed" if flags & F_OURIP else "dhcp", "-v6" if flags & F_OURIP6 else "")
    more = [n for n, f in (("CRYPTO", F_CRYPTO), ("TSO", F_TSO), ("test options", F_TEST), ("DEBUG", F_DEBUG)) if flags & f]
    return name + "".join(" " + m for m in more)


# What each system k15-studio ships says it is: its name, and CRYPTO and TSO where its
# platform has them by default (a Neoverse-N1's card cuts frames; a Pi 4 has neither).
SHIPPED = {"hz": " CRYPTO TSO", "rpi4": ""}


def shipped(name, system):
    """That system is the one make systems ships as name: that variant, made with the
    defaults alone (no option of a test, no DEBUG, CRYPTO and TSO as its platform has them).
    Exits if not."""
    flags = sysid(system)["flags"]
    plat = name.split("-")[0]
    want = name + SHIPPED.get(plat, "?")
    if variant(flags) != want:
        die("%s is the system %s, not %s: not one to ship (make systems makes it with the defaults alone)"
            % (name, variant(flags), want))


def nasm_db(text, name):
    """The bytes of `NAME: db 1,2,...` in what gen.py writes."""
    m = re.search(r"^%s: db ([\d,]+)$" % name, text, re.M)
    if not m:
        die("no %s in what gen.py wrote" % name)
    return bytes(map(int, m.group(1).split(",")))


def site_inc(text):
    """pack.py's site.inc: `%assign SITE_LEN n`, `NAME equ n`."""
    v = {m.group(1) or m.group(3): int(m.group(2) or m.group(4))
         for m in re.finditer(r"^(?:%assign (\w+) (\d+)|(\w+) equ (\d+))$", text, re.M)}
    for n in ("SITE_LEN", "PT_MASK", "AT_OFF", "A_404", "A_405", "A_400", "P80_OFF", "P80_LEN", "ETAG_AT", "ETAG_LEN"):
        if n not in v:
            die("no %s in pack.py's site.inc" % n)
    return v


def ip6sum(b):
    """16 bits that are to TCP's sum over IPv6 what the address b and 26 << 8 are (seg.s)."""
    s = 26 << 8
    for i in range(0, 16, 2):
        s += int.from_bytes(b[i:i + 2], "little")
    s = (s & 0xffff) + (s >> 16)
    return (s & 0xffff) + (s >> 16)


def rolast_bssoff(rolen):
    """start.s's two numbers for the read-only data's rolen bytes from robase: the offset of
    its last qword (it moves qwords, from the top down), and the first BSS's offset from
    BASE (behind the code's block and the data's blocks)."""
    return (rolen - 1) & ~7, BLOCK + -(-rolen // BLOCK) * BLOCK


def hs_shift(chain):
    """A handshake buffer: the power of two from 4 KiB up that holds the chain and 512 bytes
    more behind its 16 of header (os.s: HS_FL), up to 64 KiB."""
    s = 12
    while chain + 512 > (1 << s) - 16:
        s += 1
    return s


def pe_raw(img):
    """Where an EFI application's (one) section says how long it is in the file: the offset of
    its SizeOfRawData, and its PointerToRawData; None if the image has no PE header."""
    if img[:2] != b"MZ":
        return None
    pe = struct.unpack_from("<I", img, 0x3c)[0]
    if img[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", img, pe + 6)[0] != 1:
        die("the system's PE header is not the one hzstart.s makes")
    sec = pe + 24 + struct.unpack_from("<H", img, pe + 20)[0]
    return sec + 16, struct.unpack_from("<I", img, sec + 20)[0]


def make(system, gen, ip=None, ip6=None):
    """The image: SYSTEM's bytes, and behind them what GEN's files say. Exits if they do
    not fit the system, or the system does not take the addresses given."""
    sid = sysid(system)
    flags = sid["flags"]
    if bool(flags & F_OURIP) != bool(ip):
        die("this system (%s) %s" % (variant(flags), "has an IPv4 address of its own: give one (-4)" if flags & F_OURIP
                                     else "asks a DHCP server for its address: no -4 (or the -fixed system)"))
    if bool(flags & F_OURIP6) != bool(ip6):
        die("this system (%s) %s" % (variant(flags), "answers on IPv6: give its address (-6)" if flags & F_OURIP6
                                     else "has no IPv6: no -6 (or the -v6 system)"))
    ourip, our6 = 0, bytes(16)
    if ip:
        try:
            ourip = int.from_bytes(ipaddress.IPv4Address(ip).packed, "little")
        except ValueError:
            die("%s is not an IPv4 address" % ip)
    if ip6:
        try:
            a = ipaddress.IPv6Address(ip6)
        except ValueError:
            die("%s is not an IPv6 address" % ip6)
        if a.scope_id or a.ipv4_mapped:
            die("%s: an IPv6 address of its own, without a zone" % ip6)
        our6 = a.packed

    read = lambda n, mode="r": open(os.path.join(gen, n), mode).read()
    eecert = nasm_db(read("gen.inc"), "EECERT")
    if eecert[:6] != EE or eecert[6:7] != b"\x0b" or int.from_bytes(eecert[7:10], "big") != len(eecert) - 10:
        die("gen.py's EECERT is not EncryptedExtensions and a Certificate message")
    edc = nasm_db(read("regs.inc"), "EDC")
    if len(edc) != 128:
        die("gen.py's EDC is not what this tool knows (128 bytes: the base point, our key, 2 d)")
    key = edc[64:96]
    s = site_inc(read("site.inc"))
    site = read("site.bin", "rb")
    if s["SITE_LEN"] != len(site):
        die("site.bin is not what site.inc says (pack.py, run again)")
    if (s["ETAG_AT"], s["ETAG_LEN"]) != (sid["etag_at"], sid["etag_len"]):
        die("pack.py puts the ETag at %d, %d bytes; the system looks for it at %d, %d bytes: another k15"
            % (s["ETAG_AT"], s["ETAG_LEN"], sid["etag_at"], sid["etag_len"]))
    if s["AT_OFF"] != (s["PT_MASK"] + 1) * 8 or s["PT_MASK"] & (s["PT_MASK"] + 1):
        die("site.inc's path table is not pack.py's")
    if not 1 <= s["P80_LEN"] < OBMAX:
        die("what port 80 says is %d bytes: 1 up to %d (P80=redirect, or a smaller page)" % (s["P80_LEN"], OBMAX - 1))

    chain = len(eecert)
    if chain + 5120 > TRANSCRIPT or CHMAX + chain + 0x200 > TRANSCRIPT:
        die("the certificate chain is %d bytes: no more than %d" % (chain, min(TRANSCRIPT - 5120, TRANSCRIPT - CHMAX - 0x200)))

    at = len(system)                                    # DESC
    site_at = at + D_EECERT + chain
    site_at += -site_at % 8
    end = site_at + len(site)
    rolast, bssoff = rolast_bssoff(end - sid["robase"])
    if bssoff + BSS_TO_TABLES + MIN_TABLES > sid["ramsz"]:
        die("the image is %d MiB: too large for the system's memory (%d MiB)" % (end >> 20, sid["ramsz"] >> 20))

    d = dict(ROLAST=rolast, BSSOFF=bssoff, OURIP=ourip, EECERT_LEN=chain, IP6=our6, SITE_OFF=site_at - sid["robase"],
             SITE_LEN=len(site), PT_MASK=s["PT_MASK"], AT_OFF=s["AT_OFF"], P80_OFF=s["P80_OFF"],
             P80_LEN=s["P80_LEN"], OBMAX_DIV_P80=OBMAX // s["P80_LEN"], P80_ROOM=max(0, 4096 - s["P80_LEN"]),
             A_404=s["A_404"], A_405=s["A_405"], A_400=s["A_400"], IP6S=ip6sum(our6) if ip6 else 0,
             HS_SHIFT=hs_shift(chain))
    img = bytearray(system)
    img += DESC.pack(*(d[n] for n in NAMES)) + key + eecert
    img += bytes(site_at - len(img)) + site
    assert len(img) == end
    pe = pe_raw(img)
    if pe:
        struct.pack_into("<I", img, pe[0], len(img) - pe[1])
    img = bytes(img)
    bad = check(sid, len(system), img)                  # (what verify would say of it: nothing)
    if bad:
        die("the image would not pass `verify`: " + "; ".join(bad))
    return img


def descriptor(img, at):
    """The descriptor of an image whose system ends at `at` (DESC): a dict (tests, verify)."""
    if len(img) < at + DESC.size:
        die("the image ends before its descriptor does")
    return dict(zip(NAMES, DESC.unpack_from(img, at)))


def chain_key(img, ee, chain, key):
    """What is wrong with EECERT (chain bytes at ee) for the key (32 bytes, d R mod n): a
    list. It must be what gen.py makes: EncryptedExtensions, then a Certificate message whose
    every entry is a certificate (DER) without extensions, the first of them for this key (a
    key of zeros, an image made KEYLESS=1 to compare with, cannot sign: it passes)."""
    blob = img[ee:ee + chain]
    if blob[:6] != EE or blob[6:7] != b"\x0b" or int.from_bytes(blob[7:10], "big") != chain - 10 \
            or blob[10:11] != b"\0" or int.from_bytes(blob[11:14], "big") != chain - 14:
        return ["EECERT is not EncryptedExtensions and a Certificate message of EECERT_LEN bytes"]
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    certs, p = [], 14
    while p < chain:
        n = int.from_bytes(blob[p:p + 3], "big")
        if p + 3 + n + 2 > chain or blob[p + 3 + n:p + 5 + n] != b"\0\0":
            return ["EECERT's certificate list is not entries of a certificate and no extensions"]
        try:
            certs.append(x509.load_der_x509_certificate(blob[p + 3:p + 3 + n]))
        except ValueError:
            return ["EECERT holds something that is no certificate (entry %d)" % len(certs)]
        p += 5 + n
    if not certs:
        return ["EECERT has no certificate"]
    k = int.from_bytes(key, "little")
    if k:
        d = k * pow(R, -1, N256) % N256
        pub = certs[0].public_key()
        if k >= N256 or not d or not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1" \
                or ec.derive_private_key(d, ec.SECP256R1()).public_key().public_numbers() != pub.public_numbers():
            return ["the key is not the one of EECERT's first certificate"]
    return []


def check(sid, at, img):
    """What is wrong with the image's own part (img from `at`, DESC, on), for the system sid
    says: a list, empty if it is what make() makes of some chain, key, site and addresses.
    Everything the code reads through a number of the image's is followed (src/os.s: D_...):
    it must lie inside the part it is meant to (the chain, the site), so that no number makes
    the system send, compare or read anything else."""
    if len(img) < at + D_EECERT:
        return ["it ends before its descriptor and key do"]
    d, bad = descriptor(img, at), []
    flags, robase = sid["flags"], sid["robase"]
    if any(img[at + DESC_AT["HS_SHIFT"] + 1:at + D_KEY]):
        bad.append("the descriptor's zeros are not zeros")
    if (d["ROLAST"], d["BSSOFF"]) != rolast_bssoff(len(img) - robase):
        bad.append("ROLAST, BSSOFF: not where the image ends")
    if d["BSSOFF"] + BSS_TO_TABLES + MIN_TABLES > sid["ramsz"]:
        bad.append("too large for the system's memory (BSSOFF %#x, RAMSZ %#x)" % (d["BSSOFF"], sid["ramsz"]))
    # the addresses: those the variant has, and no others
    if bool(d["OURIP"]) != bool(flags & F_OURIP):
        bad.append("OURIP: %s" % ("none, for a system that has one of its own" if flags & F_OURIP else "one, for a system that asks by DHCP"))
    if any(d["IP6"]) != bool(flags & F_OURIP6):
        bad.append("IP6: %s" % ("none, for a system with IPv6" if flags & F_OURIP6 else "one, for a system without IPv6"))
    if d["IP6S"] != (ip6sum(d["IP6"]) if flags & F_OURIP6 else 0):
        bad.append("IP6S is not the sum of IP6")
    # the chain: as gen.py makes it, for this key, short enough for the transcript, its buffer
    chain, ee, most = d["EECERT_LEN"], at + D_EECERT, min(TRANSCRIPT - 5120, TRANSCRIPT - CHMAX - 0x200)
    if not 14 <= chain <= most or ee + chain > len(img):
        return bad + ["EECERT_LEN %d: 14 up to %d, inside the image" % (chain, most)]
    bad += chain_key(img, ee, chain, img[at + D_KEY:at + D_EECERT])
    if d["HS_SHIFT"] != hs_shift(chain):
        bad.append("HS_SHIFT %d, for a chain that takes %d" % (d["HS_SHIFT"], hs_shift(chain)))
    # the site: 8-aligned behind the chain, to the image's end
    n, site = d["SITE_LEN"], ee + chain + -(ee + chain) % 8
    if robase + d["SITE_OFF"] != site or any(img[ee + chain:site]):
        return bad + ["SITE_OFF: not the 8-aligned place behind the chain (zeros between)"]
    if site + n != len(img):
        return bad + ["SITE_LEN: the site does not end where the image does"]
    u32 = lambda o: int.from_bytes(img[o:o + 4], "little")
    u16 = lambda o: int.from_bytes(img[o:o + 2], "little")
    # port 80's answer (seg.s): inside the site, and the numbers that go by its length
    p80 = d["P80_LEN"]
    if not 1 <= p80 < OBMAX or d["P80_OFF"] + p80 > n:
        bad.append("P80_OFF, P80_LEN: 1 up to %d bytes inside the site" % (OBMAX - 1))
    elif (d["OBMAX_DIV_P80"], d["P80_ROOM"]) != (OBMAX // p80, max(0, 4096 - p80)):
        bad.append("OBMAX_DIV_P80, P80_ROOM: not what P80_LEN makes")
    # the tables (pack.py): the path table, then the responses, 16 bytes each, the last of
    # them the 400 (so many as A_40x say: 0 up to the largest); each response inside the site
    mask, at_off, nresp = d["PT_MASK"], d["AT_OFF"], max(d["A_404"], d["A_405"], d["A_400"]) + 1
    if mask & (mask + 1) or at_off != (mask + 1) * 8 or nresp > NRESP or at_off + 16 * nresp > n:
        return bad + ["PT_MASK, AT_OFF, A_40x: not a path table and a table of up to %d responses inside the site" % NRESP]
    resp = [struct.unpack_from("<IIII", img, site + at_off + 16 * i) for i in range(nresp)]
    for i, (off, length, head, _) in enumerate(resp):
        if off + length > n or head > length:
            return bad + ["response %d is not inside the site (its head inside it)" % i]
    # the path table (`record`): the walk ends at an empty place; a path's record is inside the
    # site, and so is every response its request can get (`pick`: the forms its flags name,
    # two and four on, and with flag 8 behind each the 304, whose ETag is read where pack.py
    # puts it)
    empty = False
    for slot in range(mask + 1):
        off = u32(site + 8 * slot + 4)
        if not off:
            empty = True
            continue
        if off + 4 > n or off + 4 + u16(site + off + 2) > n:
            return bad + ["path table place %d: its record is not inside the site" % slot]
        r = u16(site + off)
        fl = resp[r][3] if r < nresp else 0
        forms = [r] + ([r + 2] if fl & 6 else []) + ([r + 4] if fl & 4 else [])
        if any(f + (1 if fl & 8 else 0) >= nresp for f in forms):
            return bad + ["path table place %d: response %d (or a form of it) is not in the table" % (slot, r)]
        if fl & 8 and any(resp[f + 1][1] < sid["etag_at"] + sid["etag_len"] for f in forms):
            return bad + ["path table place %d: a 304 of response %d is too short for its ETag" % (slot, r)]
    if not empty:
        bad.append("the path table has no empty place: a path that is not there would be looked for for ever")
    return bad


def verify(system, img):
    """That img is system, with nothing changed but what make() changes, and behind it what
    make() puts there (check); the descriptor. Exits with what is wrong."""
    sid = sysid(system)
    if len(img) < len(system) + D_EECERT:
        die("the image is %d bytes: not even the system (%d) and a descriptor and key" % (len(img), len(system)))
    head = bytearray(img[:len(system)])
    pe = pe_raw(head)
    if pe:
        head[pe[0]:pe[0] + 4] = system[pe[0]:pe[0] + 4]
        if struct.unpack_from("<I", img, pe[0])[0] != len(img) - pe[1]:
            die("the PE header's SizeOfRawData is not the image's")
    if bytes(head) != system:
        die("the image's first %d bytes are not the system's" % len(system))
    bad = check(sid, len(system), img)
    if bad:
        die("the image is the system, but behind it: " + "; ".join(bad))
    return sid, descriptor(img, len(system))


def main(argv):
    if argv[:1] == ["shipped"] and len(argv) == 3:
        shipped(argv[1], open(argv[2], "rb").read())
        return
    if argv[:1] == ["verify"] and len(argv) == 3:
        system, img = (open(p, "rb").read() for p in argv[1:])
        sid, d = verify(system, img)
        print("%s: the system %s (%d bytes, robase at %d), then:" % (argv[2], variant(sid["flags"]), len(system), sid["robase"]))
        for n in NAMES:
            v = d[n]
            print("  %-14s %s" % (n, str(ipaddress.IPv6Address(v)) if n == "IP6" else
                                  str(ipaddress.IPv4Address(v.to_bytes(4, "little"))) if n == "OURIP" else v))
        return
    args, opts = [], {}
    i = 0
    while i < len(argv):
        if argv[i] in ("-4", "-6") and i + 1 < len(argv):
            opts[argv[i]] = argv[i + 1]
            i += 2
        else:
            args.append(argv[i])
            i += 1
    if len(args) != 3:
        sys.exit(__doc__.split("\n\n")[0])
    system, gen, out = args
    img = make(open(system, "rb").read(), gen, opts.get("-4") or None, opts.get("-6") or None)
    tmp = out + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(img)
    os.replace(tmp, out)


if __name__ == "__main__":
    main(sys.argv[1:])
