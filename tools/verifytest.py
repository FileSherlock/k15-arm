#!/usr/bin/env python3
"""verifytest.py SYSTEM IMAGE: tools/mkimage.py's `verify` against images that are SYSTEM and
something else behind it (k15's tools/verifytest.py, for this machine; `make test` runs it).

IMAGE is one `make` made of SYSTEM, with a site whose files have compressed forms and 304s
(test/www). It must pass. Then it is changed in one way at a time, each of them a number of
the image's that the code reads through, or bytes it sends, made to point at something it
must not (memory behind the site: the code adds an offset in 64 bits, so never in front of
it, where the key is), or to be what make() never makes (a chain that is not gen.py's, or not
for the key; a table the walk does not end in; memory that is not where the image ends).
Every one must be refused.
"""
import os
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import mkimage as m  # noqa: E402

system, good = (open(p, "rb").read() for p in sys.argv[1:3])
sid = m.sysid(system)
AT = len(system)
D0 = m.descriptor(good, AT)
SITE = sid["robase"] + D0["SITE_OFF"]
N = D0["SITE_LEN"]
NRESP = max(D0["A_404"], D0["A_405"], D0["A_400"]) + 1
FAR = N + 0x200000                                  # from the site's start: behind it, in the BSS


def with_desc(img, **kw):
    d = m.descriptor(img, AT)
    d.update(kw)
    img = bytearray(img)
    img[AT:AT + m.DESC.size] = m.DESC.pack(*(d[n] for n in m.NAMES))
    return bytes(img)


def poke(img, off, fmt, *v):
    img = bytearray(img)
    struct.pack_into(fmt, img, off, *v)
    return bytes(img)


def resp_at(i):
    return SITE + D0["AT_OFF"] + 16 * i


def resp(img, i):
    return struct.unpack_from("<IIII", img, resp_at(i))


def slots(img):
    """(place, hash, record offset, response number) of each path in the table."""
    out = []
    for s in range(D0["PT_MASK"] + 1):
        h, off = struct.unpack_from("<II", img, SITE + 8 * s)
        if off:
            out.append((s, h, off, struct.unpack_from("<H", img, SITE + off)[0]))
    return out


def a_path(flag):
    """A path whose response has this flag (8: a 304 behind each form; 4: a brotli form)."""
    for s, h, off, r in slots(good):
        if resp(good, r)[3] & flag:
            return s, off, r
    sys.exit("verifytest.py: the site has no file with flag %d: make it with tools/mksite.py" % flag)


def p80_far(img):
    return with_desc(img, P80_OFF=FAR, P80_LEN=32, OBMAX_DIV_P80=m.OBMAX // 32, P80_ROOM=4096 - 32)


def response_far(img):
    return poke(img, resp_at(D0["A_404"]), "<III", FAR, 32, 32)


def etag_far(img):
    s, off, r = a_path(8)
    return poke(img, resp_at(r + 1), "<III", FAR, 51, 51)


def record_far(img):
    s, off, r = a_path(8)
    return poke(img, SITE + 8 * s + 4, "<I", FAR)


def other_key(img):
    d = 0x1234567890ABCDEF1234567890ABCDEF % m.N256
    return poke(img, AT + m.D_KEY, "32s", (d * m.R % m.N256).to_bytes(32, "little"))


def other_chain_byte(img):                          # (a byte of the first certificate's DER)
    return poke(img, AT + m.D_EECERT + 20, "B", good[AT + m.D_EECERT + 20] ^ 1)


def full_table(img):
    s, h, off, r = slots(img)[0]
    for t in range(D0["PT_MASK"] + 1):
        if not struct.unpack_from("<I", img, SITE + 8 * t + 4)[0]:
            img = poke(img, SITE + 8 * t, "<II", h, off)
    return img


def form_beyond(img):                               # (the 400, the last response, with forms)
    s, off, r = a_path(8)
    img = poke(img, SITE + off, "<H", NRESP - 1)
    return poke(img, resp_at(NRESP - 1) + 12, "<I", resp(img, NRESP - 1)[3] | 6)


CASES = [
    ("port 80's answer far behind the site", p80_far),
    ("port 80's answer one byte beyond the site", lambda i: with_desc(i, P80_OFF=N - D0["P80_LEN"] + 1)),
    ("P80_ROOM not what P80_LEN makes", lambda i: with_desc(i, P80_ROOM=D0["P80_ROOM"] + 64)),
    ("a response far behind the site (the 404's)", response_far),
    ("a response one byte beyond the site", lambda i: poke(i, resp_at(NRESP - 1) + 4, "<I", N - resp(i, NRESP - 1)[0] + 1)),
    ("a response's head longer than it", lambda i: poke(i, resp_at(D0["A_404"]) + 8, "<I", resp(i, D0["A_404"])[1] + 1)),
    ("a 304 (its ETag) far behind the site", etag_far),
    ("a 304 too short for its ETag", lambda i: poke(i, resp_at(a_path(8)[2] + 1) + 4, "<II", 20, 20)),
    ("a path's record far behind the site", record_far),
    ("a path's response not in the table", lambda i: poke(i, SITE + a_path(8)[1], "<H", NRESP)),
    ("a path's response whose forms are not in the table", form_beyond),
    ("a path table without an empty place", full_table),
    ("a table of responses beyond the site (A_400)", lambda i: with_desc(i, A_400=min((N - D0["AT_OFF"]) // 16 + 1, 0xFFFF))),
    ("EECERT that is not EncryptedExtensions", lambda i: poke(i, AT + m.D_EECERT, "B", 9)),
    ("EECERT with a certificate that is not one", other_chain_byte),
    ("a key that is not the certificate's", other_key),
    ("a key of n or more", lambda i: poke(i, AT + m.D_KEY, "32s", b"\xff" * 32)),
    ("HS_SHIFT one too small", lambda i: with_desc(i, HS_SHIFT=D0["HS_SHIFT"] - 1)),
    ("EECERT_LEN 64 KiB", lambda i: with_desc(i, EECERT_LEN=0xFFFF)),
    ("BSSOFF not where the image ends", lambda i: with_desc(i, BSSOFF=D0["BSSOFF"] + m.BLOCK)),
    ("SITE_OFF 8 bytes on", lambda i: with_desc(i, SITE_OFF=D0["SITE_OFF"] + 8)),
    ("the descriptor's zeros not zeros", lambda i: poke(i, AT + m.D_KEY - 1, "B", 1)),
    ("an IPv4 address for a system that asks by DHCP" if not sid["flags"] & m.F_OURIP else "no IPv4 address",
     lambda i: with_desc(i, OURIP=0 if sid["flags"] & m.F_OURIP else 0x0F02000A)),
    ("a byte short", lambda i: i[:-1]),
]

bad = 0
ok = not m.check(sid, AT, good)
print("%s  the image make made passes" % ("ok  " if ok else "FAIL"))
bad |= not ok
with tempfile.TemporaryDirectory() as t:
    for name, change in CASES:
        img = change(good)
        why = m.check(sid, AT, img)
        p = os.path.join(t, "x.bin")
        open(p, "wb").write(img)
        refused = subprocess.run([sys.executable, os.path.join(HERE, "mkimage.py"), "verify", sys.argv[1], p],
                                 capture_output=True).returncode != 0
        good_case = img != good and why and refused
        print("%s  refused: %s  (%s)" % ("ok  " if good_case else "FAIL", name, "; ".join(why)[:110] or "nothing said"))
        bad |= not good_case
print("all ok" if not bad else "FAILED")
sys.exit(bad)
