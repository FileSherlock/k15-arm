"""unit.py BUILD [name ...]: routines of the image, one by one, in QEMU (virt, Cortex-A72,
EL2), against Python. test/drv.s runs the calls this file lists and writes what they left.
Each test_* function below makes calls and says what must come out; `make test`."""
import hashlib, hmac as HM, os, random, select, socket, struct, subprocess, sys, tempfile, time

IN, OUT, BSS, LOAD = 0x42000000, 0x43000000, 0x41000000, 0x40000000
build = sys.argv[1]
nm = subprocess.run(["toolchain/usr/bin/aarch64-linux-gnu-nm", build + "/os.elf"], capture_output=True,
                    text=True, check=True, env={"LD_LIBRARY_PATH": "toolchain/usr/lib/x86_64-linux-gnu"}).stdout
SYM = {p[2]: (int(p[0], 16), p[1]) for p in (l.split() for l in nm.splitlines()) if len(p) == 3}

def sym(n):
    """Where a routine is as loaded, or what an equate says."""
    a, k = SYM[n]
    return a if k in "aA" else a + LOAD
def bss(n, off=0): return BSS + sym(n) + off
def ro(n): return sym(n)

class Run:
    """A list of calls, run in one QEMU; `data` puts bytes in memory and says where."""
    def __init__(self): self.calls, self.blob, self.want = [], bytearray(), []
    def data(self, b):
        a = IN + 0x100000 + len(self.blob)
        self.blob += bytes(b) + bytes(-len(b) % 16)
        return a
    def space(self, n): return self.data(bytes(n))
    def call(self, fn, *x, dump=(0, 0), s={}, want=None, name=""):
        """fn(x0..x7), with s = {19: .., ..} for x19-x24; afterwards `dump` = (address, length)
        must hold `want` (bytes), if given. Returns the call's number, for `res`."""
        r = list(x) + [0] * (8 - len(x)) + [s.get(i, 0) for i in range(19, 25)]
        self.calls.append(struct.pack("<17Q", sym(fn) if isinstance(fn, str) else fn, *r, *dump))
        self.want.append((want, name or str(fn)))
        return len(self.calls) - 1
    def run(self, cpu="cortex-a72", timeout=600, more=(), qemu=(), fds=(), during=None):
        """Runs the calls. more, qemu: more arguments for QEMU; fds: file descriptors it inherits;
        during(p): called while it runs (p: its Popen), e.g. to be the other end of a wire."""
        with tempfile.TemporaryDirectory() as d:
            cmds = b"".join(self.calls) + bytes(8)
            assert len(cmds) <= 0x100000
            open(d + "/in.bin", "wb").write(cmds + bytes(0x100000 - len(cmds)) + self.blob)
            p = subprocess.Popen(["qemu-system-aarch64", "-M", "virt,virtualization=on", "-cpu", cpu, "-m", "512",
                                  "-display", "none", "-serial", "stdio", "-semihosting-config", "enable=on,target=native",
                                  "-kernel", os.path.abspath(build + "/kernel8.img"),
                                  "-device", "loader,file=%s/in.bin,addr=0x%x,force-raw=on" % (d, IN), *more, *qemu],
                                 cwd=d, stdout=subprocess.PIPE, stderr=subprocess.PIPE, pass_fds=fds)
            try:
                if during: during(p)
                stdout, stderr = p.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                p.kill()
                sys.exit("TIMEOUT after %d s: %s" % (timeout, p.communicate()[1][-200:]))
            except BaseException:
                p.kill()
                p.wait()
                raise
            out = open(d + "/out.bin", "rb").read() if os.path.exists(d + "/out.bin") else b""
        if p.returncode:
            if len(out) < 24: sys.exit("QEMU: exit %d %s" % (p.returncode, stderr[-300:]))
            esr, elr, far = struct.unpack("<3Q", out[:24])
            sys.exit("FAULT esr=%x elr=%x (image+%x) far=%x %s" % (esr, elr, elr - LOAD, far, stdout[-200:]))
        self.res, at, bad = [], 0, 0
        for c, (want, name) in zip(self.calls, self.want):
            x0, fl = struct.unpack_from("<2Q", out, at)
            n = struct.unpack_from("<Q", c, 128)[0]
            got = out[at + 16:at + 16 + n]
            at += 16 + n
            self.res.append((x0, fl >> 28, got))
            if want is not None and got != bytes(want):
                bad += 1
                if bad <= 3: print("FAIL %s\n  got  %s\n  want %s" % (name, got.hex(), bytes(want).hex()))
        return bad

def test_sha():
    """shaconst's tables; sha256, hmac, expand, keys against hashlib."""
    r = Run()
    P = [p for p in range(2, 312) if all(p % d for d in range(2, p))]
    def frac(p, e):                      # floor(frac(p^(1/e)) * 2^32), exactly
        y = 0
        for b in range(40, -1, -1):
            if (y | 1 << b) ** e <= p << 32 * e: y |= 1 << b
        return y & 0xffffffff
    r.call("tnop", dump=(bss("KT"), 256), want=struct.pack("<64I", *[frac(p, 3) for p in P]), name="KT")
    h = [frac(p, 2) for p in P[:8]]
    r.call("tnop", dump=(bss("HT"), 32), want=struct.pack("<8I", *[h[i ^ 1] for i in range(8)]), name="HT")
    out = r.space(64)
    for n in list(range(0, 130)) + [191, 192, 247, 248, 1000, 4097]:
        m = os.urandom(n)
        r.call("sha256", out, r.data(m), n, dump=(out, 32), want=hashlib.sha256(m).digest(), name="sha256 %d" % n)
    for n in (0, 1, 31, 32, 55, 64):
        k, m = os.urandom(32), os.urandom(n)
        r.call("hmac", out, r.data(m), n, s={19: r.data(k)}, dump=(out, 32),
               want=HM.new(k, m, "sha256").digest(), name="hmac %d" % n)
    def hkdf(k, L, label, ctx):
        info = struct.pack(">HB", L, 6 + len(label)) + b"tls13 " + label + bytes([len(ctx)]) + ctx
        return HM.new(k, info + b"\x01", "sha256").digest()
    k, c = os.urandom(32), os.urandom(32)
    for lab, L, text in (("L_DER", 32, b"derived"), ("L_SHTS", 32, b"s hs traffic"), ("L_FIN", 32, b"finished"),
                         ("L_KEY", 16, b"key"), ("L_IV", 12, b"iv")):
        r.call("expand", out, ro(lab), 0, r.data(c), s={19: r.data(k)}, dump=(out, 32),
               want=hkdf(k, L, text, c), name="expand " + lab)
        r.call("expand", out, ro(lab), 0, 0, s={19: r.data(k)}, dump=(out, 32),
               want=hkdf(k, L, text, b""), name="expand0 " + lab)
    r.call("keys", out, s={19: r.data(k)}, dump=(out, 64),
           want=hkdf(k, 16, b"key", b"") + hkdf(k, 12, b"iv", b""), name="keys")
    look = []                            # copy: eight bytes at a time, then one; nothing around
    for n in list(range(41)) + [64, 100]:    # it touched; x0, x1 moved on, x2 = 0, x3, x4 kept
        sa, da, m = n % 8, 3 * n % 8, os.urandom(n)
        src, dst, keep = r.data(bytes(sa) + m), r.data(b"\xa5" * (n + 16)), r.space(32)
        look.append((r.call("tkeep", dst + da, src + sa, n, 0x33, 0x44, 0, keep, sym("copy"), dump=(dst, n + 16),
                            want=b"\xa5" * da + m + b"\xa5" * (16 - da), name="copy %d" % n), dst + da + n, n))
        r.call("tnop", dump=(keep, 32), want=struct.pack("<4Q", src + sa + n, 0, 0x33, 0x44), name="copy keeps %d" % n)
    bad = r.run()
    for i, end, n in look:
        if r.res[i][0] != end:
            bad += 1
            print("FAIL copy %d: x0 = %x for %x" % (n, r.res[i][0], end))
    return bad

def test_setup():
    """`tables`: the table space divided as k15's start.asm divides it for one processor (the
    formulas in `layout`), all of it zero, nothing around it touched; CNTDIV; `setup` as far
    as the tables; `secrets`: what every key schedule starts with, against hashlib."""
    HS, TSH, BUCKET, PSLOT, TSLOT = (sym(n) for n in ("HS_SHIFT", "TSHARE", "BUCKET", "PSLOT", "TSLOT"))
    CAP = SYM["CAP"][0] // BUCKET if "CAP" in SYM else 1 << 64   # (make CAP=n: buckets at most)
    c, hs = sym("CHAIN_LEN"), 12                                 # HS_SHIFT, as os.asm finds it
    for _ in range(4):
        if c + 512 > (1 << hs) - 16: hs += 1
    assert hs == HS and c + 512 <= (1 << hs) - 16, "HS_SHIFT"
    def layout(lo, hi):
        """start.asm's arithmetic (without its rings of frames, which other processors fill)."""
        n = 1 << min(15, ((hi - lo) >> 17).bit_length() - 1)     # bsr, 15 at most
        v = {"HSP": lo, "HSMASK": n - 1, "TMMASK": 4 * n - 1}
        v["OOBASE"] = lo + (n << HS)                             # n handshake buffers
        v["TMF"] = v["OOBASE"] + (n << 11)                       # n places of 2 KiB
        v["TMT"] = v["TMF"] + (4 * n << 7)                       # 4 n SYNs of 128 bytes
        v["TQB"] = v["TMT"] + (4 * n << 2)                       # 4 n dwords
        v["TT"] = v["TQB"] + (4 * n << 6)                        # 4 n waiting connections of 64 bytes
        rest = hi - v["TT"]
        v["TT+8"] = min(rest >> (TSH + 11), CAP)                 # buckets of BUCKET * TSLOT = 2048 bytes
        v["PT"] = v["TT"] + (v["TT+8"] << 11)
        v["PT+8"] = min((rest - (v["TT+8"] << 11)) // (BUCKET * PSLOT), CAP)
        return v
    def at(name): return sym(name[:-2]) + 8 if name.endswith("+8") else sym(name)
    def put(img, v):
        for name, x in v.items(): struct.pack_into("<I" if name.endswith("MASK") else "<Q", img, at(name), x)
    r, MiB, PAT, cases = Run(), 1 << 20, 0x5a5a5a5aa5a5a5a5, []
    part = lambda run, label, **kw: run.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym(label), **kw)
    frq = r.call("tfrq")
    for label, lo, size in (("setup", 0x44000000, 2), ("tables", 0x44000000, 64), ("tables", 0x44000000, 256),
                            ("tables", 0x45e00000, 98), ("tables", 0x44200000, 126), ("tables", 0x44000000, 130),
                            ("tables", 0x5f000000, 14)):
        hi = lo + size * MiB
        r.call("tfill", lo - 4096, hi + 4096, PAT)               # (the space is not zero before, and for
        if label == "tables": r.call("tfill", BSS, BSS + 0xe0, PAT)  # `tables` alone the variables are not either)
        calls = [r.call("tdiff", lo, hi, 0),                     # so many qwords are not zero before,
                 part(r, label, s={19: 0x43e00000, 20: lo, 21: hi}, dump=(BSS, 0xe0)),
                 r.call("tdiff", lo, hi, 0),                     # none after,
                 r.call("tdiff", lo - 4096, lo, PAT), r.call("tdiff", hi, hi + 4096, PAT)]  # the rest as it was
        cases.append((label, lo, hi, calls))
    bad = r.run()
    zero, eh = bytes(32), hashlib.sha256(b"").digest()           # RFC 8446, 7.1 (the values: RFC 8448)
    es = HM.new(zero, zero, "sha256").digest()
    d1 = HM.new(es, struct.pack(">HB", 32, 13) + b"tls13 derived" + bytes([32]) + eh + b"\x01", "sha256").digest()
    assert es.hex() == "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"
    assert d1.hex() == "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba"
    slots = bytearray(256)
    for name, x in (("S_Z", zero), ("S_EH", eh), ("S_ES", es), ("S_D1", d1)):
        o = (sym(name) + 128) % (1 << 64)
        slots[o:o + 32] = x
    r2 = Run()                                                   # (cpu max: `rand` may ask for RNDR)
    part(r2, "secrets", dump=(bss("SLOTS"), 256), want=slots, name="secrets: SLOTS")
    hks = r2.call("tnop", dump=(bss("HKS"), 176))
    bad += r2.run(cpu="max")
    def fail(what):
        nonlocal bad
        bad += 1
        print("FAIL setup: " + what)
    PB, TB = BUCKET * PSLOT, BUCKET * TSLOT
    for label, lo, hi, (full, i, none, below, above) in cases:
        t, v, got = "%s %#x..%#x: " % (label, lo, hi), layout(lo, hi), r.res[i][2]
        img = bytearray(struct.pack("<Q", PAT if label == "tables" else 0) * (0xe0 // 8))
        v["CNTDIV"] = r.res[frq][0] >> 11
        g = lambda name: struct.unpack_from("<I" if name.endswith("MASK") else "<Q", got, at(name))[0]
        for name, x in v.items():
            if g(name) != x: fail(t + "%s = %#x, not %#x" % (name, g(name), x))
        put(img, v)                                              # (what else is there stays as it was:
        if label == "tables" and got != img: fail(t + "another variable changed")  # `tables` writes no more)
        n = g("HSMASK") + 1                                      # the parts, one behind the other, in the space:
        edges = [g(x) for x in ("HSP", "OOBASE", "TMF", "TMT", "TQB", "TT", "PT")] + [g("PT") + g("PT+8") * PB]
        sizes = [n << HS, n << 11, 4 * n * 128, 4 * n * 4, 4 * n * 64, g("TT+8") * TB]
        ok = n & (n - 1) == 0 and n <= 1 << 15 and n << 17 <= hi - lo and (n == 1 << 15 or n << 18 > hi - lo)
        ok = ok and g("TMMASK") == 4 * n - 1 and edges[0] == lo and edges[-1] <= hi
        ok = ok and [b - a for a, b in zip(edges, edges[1:])][:6] == sizes
        if CAP >> 64: ok = ok and hi - edges[-1] < PB            # (and no bucket's worth is left over)
        if not ok: fail(t + "the parts do not follow each other inside the space")
        if r.res[full][0] != (hi - lo) // 8 or r.res[none][0]: fail(t + "not filled before, or not all zero after")
        if r.res[below][0] or r.res[above][0]: fail(t + "written outside the space")
    q = struct.unpack("<22Q", r2.res[hks][2])
    if not any(q): print("     (setup: `rand` is a stub, the key of `prf` is not made yet)")
    elif len(set(q)) < 22 or 0 in q: fail("HKS is not 22 different random qwords")
    return bad

def test_aes():
    """sboxinit's table; the key schedule and the cipher (FIPS-197, random keys, round keys of
    our own); seal and open against AESGCM, and what open must refuse."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    r = Run()
    def mul(a, b):                       # in GF(2^8)
        p = 0
        for _ in range(8):
            p ^= a * (b & 1)
            a, b = (a << 1) ^ (0x11b if a & 0x80 else 0), b >> 1
        return p
    rol = lambda x, n: (x << n | x >> 8 - n) & 255
    inv = [0] + [next(b for b in range(1, 256) if mul(a, b) == 1) for a in range(1, 256)]
    S = bytes(q ^ rol(q, 1) ^ rol(q, 2) ^ rol(q, 3) ^ rol(q, 4) ^ 0x63 for q in inv)
    assert S[:4].hex() == "637c777b" and S[0x53] == 0xed
    r.call("tnop", dump=(bss("SBOX"), 256), want=S, name="SBOX")

    def schedule(key):                   # FIPS-197, 5.2
        w = [key[i:i + 4] for i in range(0, 16, 4)]
        rc = 1
        for i in range(4, 44):
            t = w[i - 1]
            if i % 4 == 0:
                t = bytes([S[t[1]] ^ rc, S[t[2]], S[t[3]], S[t[0]]])
                rc = mul(rc, 2)
            w.append(bytes(a ^ b for a, b in zip(w[i - 4], t)))
        return b"".join(w)
    def cipher(rk, b):                   # FIPS-197, 5.1, with round keys as they come
        x = lambda a, k: bytes(p ^ q for p, q in zip(a, k))
        b = x(b, rk[:16])
        for n in range(1, 11):
            b = bytes(S[b[5 * i % 16]] for i in range(16))
            if n < 10:
                b = bytes(mul(c[i], 2) ^ mul(c[(i + 1) % 4], 3) ^ c[(i + 2) % 4] ^ c[(i + 3) % 4]
                          for c in (b[j:j + 4] for j in range(0, 16, 4)) for i in range(4))
            b = x(b, rk[16 * n:16 * n + 16])
        return b
    assert schedule(bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"))[160:].hex() == "d014f9a8c9ee2589e13f0cc8b6630ca6"
    ecb = lambda k, b: Cipher(algorithms.AES(k), modes.ECB()).encryptor().update(b)
    blk, junk = r.space(16), r.space(64)
    for i in range(10):
        k, b = (bytes(range(16)), bytes(range(0, 256, 17))) if i == 0 else (os.urandom(16), os.urandom(16))
        want = ecb(k, b)
        assert i or want.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
        assert cipher(schedule(k), b) == want
        r.call("seal", junk, junk, 0, 0, 23, s={19: r.data(k + bytes(32))}, dump=(bss("RK"), 176),
               want=schedule(k), name="round keys %d" % i)
        r.call("copy", blk, r.data(b), 16)
        r.call("taes", blk, dump=(blk, 16), want=want, name="aes %d" % i)
    for i in range(4):                   # `prf`: round keys that are simply random, at HKS
        rk, b = os.urandom(176), os.urandom(16)
        r.call("copy", bss("HKS"), r.data(rk), 176)
        r.call("copy", blk, r.data(b), 16)
        r.call("taes", blk, bss("HKS"), dump=(blk, 16), want=cipher(rk, b), name="aesr %d" % i)

    def record(kiv, num, pt, typ):       # RFC 8446, 5.2 and 5.3
        k, iv = kiv[:16], kiv[32:44]
        nonce = iv[:8] + bytes(a ^ b for a, b in zip(iv[8:], struct.pack(">I", num)))
        hdr = b"\x17\x03\x03" + struct.pack(">H", len(pt) + 17)
        return hdr + AESGCM(k).encrypt(nonce, pt + bytes([typ]), hdr)
    fence = lambda n: b"\xa5" * 32 + bytes(n) + b"\x5a" * 32
    look = []
    def sealed(kiv, num, pt, typ, name):
        rec, n = record(kiv, num, pt, typ), len(pt)
        out, keep = r.data(fence(n + 22)), r.space(32)
        x = (out + 32, r.data(pt + os.urandom(32)), n, num, typ)
        r.call("tkeep", *x, 0, keep, sym("seal"), s={19: r.data(kiv)}, dump=(out, n + 22 + 64),
               want=fence(0)[:32] + rec + fence(0)[32:], name="seal " + name)
        look.append((len(r.calls) - 1, out + 32 + n + 22, None, "seal " + name))
        r.call("tnop", dump=(keep, 32), want=struct.pack("<4Q", *x[1:]), name="seal keeps " + name)
        return rec
    def opened(kiv, num, body, pt, good, name, numx=0, n=None):
        # body: what the record holds behind its header, with its tag (n: how much of it is said
        # to be ciphertext); pt: what `open` must make of it, with the tag behind
        n = len(body) - 16 if n is None else n
        out, keep = r.data(fence(n + 16)), r.space(32)
        x = (out + 32, r.data(body), n, num | numx << 32)
        r.call("tkeep", *x, 0xee, 0, keep, sym("open"), s={19: r.data(kiv)},
               dump=(out, n + 16 + 64) if pt is not None else (out, 32), name="open " + name,
               want=fence(0)[:32] + pt + fence(0)[32:] if pt is not None else fence(0)[:32])
        look.append((len(r.calls) - 1, out + 32 + n + 16, good, "open " + name))
        r.call("tnop", dump=(keep, 32), want=struct.pack("<4Q", *x[1:], 0), name="open keeps " + name)
    for n in list(range(71)) + [255, 256, 1000, 1460, 16384]:
        kiv, pt = os.urandom(44), os.urandom(n)
        num = (0, 1, 0x01020304, 0xffffffff, 0x80000000)[n % 5] if n < 60 else struct.unpack("<I", os.urandom(4))[0]
        typ = (23, 22, 21, 20)[n % 4]
        rec = sealed(kiv, num, pt, typ, "%d" % n)
        opened(kiv, num, rec[5:], pt + bytes([typ]) + rec[-16:], True, "%d" % n, numx=n)
    for n in (0, 1, 15, 16, 17, 40, 1460):
        kiv, pt, num = os.urandom(44), os.urandom(n), 0x1234 + n
        body = record(kiv, num, pt, 23)[5:]
        flip = lambda at, bit=1: body[:at] + bytes([body[at] ^ bit]) + body[at + 1:]
        for i in range(16):              # every byte of the tag counts,
            opened(kiv, num, flip(n + 1 + i, 1 << i % 8), pt + b"\x17" + body[-16:], False, "%d tag byte %d" % (n, i))
        for at in {0, n // 2, n}:        # and every part of what it is over: the ciphertext,
            opened(kiv, num, flip(at, 0x80), None, False, "%d ciphertext byte %d" % (n, at))
        opened(kiv, num + 1, body, None, False, "%d number" % n)                    # the number,
        opened(kiv, num ^ 1 << 31, body, None, False, "%d number's top" % n)
        opened(kiv[:5] + bytes([kiv[5] ^ 4]) + kiv[6:], num, body, None, False, "%d key" % n)    # the key and the iv,
        opened(kiv[:43] + bytes([kiv[43] ^ 1]), num, body, None, False, "%d iv" % n)
        opened(kiv, num, body, None, False, "%d length" % n, n=n)                   # the length
    hdr = b"\x17\x03\x03\0\x10"          # (nothing between header and tag: no record of TLS 1.3)
    opened(kiv, 0, AESGCM(kiv[:16]).encrypt(kiv[32:], b"", hdr), None, False, "nothing")
    bad = r.run()
    for i, end, good, name in look:
        x0, fl, _ = r.res[i]
        if x0 != end or good is not None and (fl & 5) != (1 if good else 4):  # vs / vc and eq
            bad += 1
            print("FAIL %s: x0 = %x for %x, flags %x" % (name, x0, end, fl))
    return bad

def k15ec():
    """k15's tools/ec.py: the curves' formulas and a model of the arithmetic."""
    for d in (os.environ.get("K15"), "../k15"):
        if d and os.path.exists(d + "/tools/ec.py"):
            sys.dont_write_bytecode = True          # (nothing is written into k15)
            sys.path.insert(0, d + "/tools")
            import ec
            return ec
    sys.exit("unit.py: k15's tools/ec.py is not found (K15=...)")

def vmprog(*ops):
    """A program for `vm`: (dst, a, op, b), registers as numbers, op one of + - * 1*."""
    p = b"".join(bytes([a << 4 | b, {"+": 0, "-": 8, "*": 4, "1*": 5}[op] << 4 | dst])
                 for dst, a, op, b in ops)
    return p[:-1] + bytes([p[-1] | 0x20])          # (the last one ends it)

def x25519(k, u):
    """RFC 7748's X25519, on bytes."""
    p = 2 ** 255 - 19
    k = int.from_bytes(k, "little") & ((1 << 255) - 8) | 1 << 254
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in reversed(range(255)):
        kt = k >> t & 1
        if swap ^ kt: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B, C, D = (x2 + z2) % p, (x2 - z2) % p, (x3 + z3) % p, (x3 - z3) % p
        AA, BB, DA, CB = A * A % p, B * B % p, D * A % p, C * B % p
        E = (AA - BB) % p
        x3, z3 = (DA + CB) ** 2 % p, x1 * (DA - CB) ** 2 % p
        x2, z2 = AA * BB % p, E * (AA + 121665 * E) % p
    if swap: x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, "little")

def test_curves():
    """ecinit's fields, constants and tables; `vm`'s arithmetic and `inv` in the three fields
    against k15's model and Python's integers; xdh against RFC 7748 and pyca's X25519; sign
    (with stock, binv, comb, rand) against pyca's ECDSA and the certificate's key; that xdh,
    stock and sign take as many instructions whatever the secrets are."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec as EC, utils
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    ec = k15ec()
    R, W, P = ec.R, ec.W, ec.P25519
    le = lambda v, n=32: v.to_bytes(n, "little")
    num = lambda b: int.from_bytes(b, "little")
    rnd = lambda: num(os.urandom(32))
    key = serialization.load_pem_private_key(open((os.environ.get("CERT") or "cert") + "/server.key", "rb").read(), None)
    d = key.private_numbers().private_value
    V = lambda n: sym("V_" + n) // 32
    mach, bad = ec.Machine(), 0
    def block(r, x):                     # 16 registers, at a multiple of 32 as REGS is
        if len(r.blob) % 32: r.space(16)
        return r.data(b"".join(map(le, x)))
    fields = (("F25519", ec.F25519), ("FP256", ec.FP256), ("FN256", ec.FN256))

    # --- what boot left; the arithmetic; the inversions (no generator needed: a Cortex-A72) ---
    r = Run()
    for name, f in fields:
        r.call("tnop", dump=(bss(name, sym("F_M")), 40), name=name, want=le(f.M) + le(f.minv * (name == "FN256"), 8))
    r.call("tnop", dump=(bss("KOFFV"), 32), want=le(ec.KOFF), name="KOFFV")
    regs = [0] * 16
    regs[V("ONE")], regs[V("A24")], regs[V("C")], regs[V("D")] = 1, 121666, 2 * ec.D25519 % P, d * R % ec.N256
    for n in ("ZERO", "ONE", "A24", "D"):
        r.call("tnop", dump=(bss("REGS", 32 * V(n)), 32), want=le(regs[V(n)]), name="register " + n)
    regc = r.call("tnop", dump=(bss("REGS", 32 * V("C")), 32))     # (made at boot: mod p)
    # a + b, a - b, a b, a^2, (one limb of a) b, and results that go where an operand is
    prog = r.data(vmprog((3, 1, "+", 2), (4, 1, "-", 2), (5, 1, "*", 2), (6, 1, "*", 1), (7, 9, "1*", 2),
                         (8, 2, "-", 1), (10, 5, "+", 5), (10, 10, "*", 10), (10, 10, "*", 2), (10, 2, "*", 10),
                         (11, 10, "-", 10), (12, 2, "+", 2), (12, 12, "-", 1), (12, 1, "+", 12)))
    for name, f in fields:
        mach.f = f
        edge = [0, 1, 2, 38, f.m - 1, f.m, f.m + 1, f.M - 1, R - 1, R - 2, R - 38, R - f.M, 1 << 255, W - 1, W,
                (1 << 192) - 1, R - W, (R - 1) // 3, (R - 1) // 255 * 0x80]
        pairs = [(a, b) for a in edge for b in edge] + [(rnd(), rnd()) for _ in range(100)] \
            + [(rnd(), b) for b in edge] + [(a, rnd()) for a in edge]
        for a, b in pairs:
            x = [0] * 16
            x[1], x[2], x[9] = a, b, a % W
            want = list(x)
            want[3], want[4], want[5], want[6] = mach.add(a, b), mach.sub(a, b), mach.mul(a, b), mach.mul(a, a)
            want[7], want[8] = mach.mul(a % W, b), mach.sub(b, a)
            t = mach.add(want[5], want[5])
            t = mach.mul(t, t)
            t = mach.mul(t, b)
            want[10] = mach.mul(b, t)
            want[11] = mach.sub(want[10], want[10])
            t = mach.add(b, b)
            t = mach.sub(t, a)
            want[12] = mach.add(a, t)
            for i, c in ((5, a * b), (6, a * a), (7, a % W * b)):      # (the model itself, against Python)
                assert want[i] % f.m == c * (pow(R, -1, f.m) if f.minv else 1) % f.m
            assert want[3] % f.m == (a + b) % f.m and want[4] % f.m == (a - b) % f.m and want[11] == 0
            at = block(r, x)
            r.call("vm", s={19: prog, 20: bss(name), 21: at}, dump=(at, 512), want=b"".join(map(le, want)),
                   name="%s %x %x" % (name, a, b))
    inv = []                             # T1 = T0^(m - 2): the inverse; of a raw number in a Montgomery field, R^2 / it
    for name, f in fields:
        for a in [0, 1, 2, f.m - 1, f.m + 1, R - 1] + [rnd() for _ in range(12)]:
            x = [0] * 16
            x[V("T0")] = a
            if f.minv: x[V("T1")] = a
            at = block(r, x)
            inv.append((r.call("inv", s={20: bss(name), 21: at}, dump=(at + 32 * V("T1"), 32)), name, f,
                        pow(a, f.m - 2, f.m) * (pow(R, 3 - f.m, f.m) if f.minv else 1) % f.m))
    te = r.call("tnop", dump=(bss("TABE"), 1 << 17))
    tp = r.call("tnop", dump=(bss("TABP"), 1 << 17))
    # xdh: RFC 7748's vectors (5.2, 6.1); random ones, with u as a client may send it (a top bit, 2^255 - 19
    # or more); every point of small order (the secret is zero, and xdh says so: eq)
    h = bytes.fromhex
    kat = [(h("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
            h("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"),
            h("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552")),
           (h("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d"),
            h("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493"),
            h("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957")),
           (h("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"),
            h("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"),
            h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")),
           (h("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb"),
            h("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"),
            h("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")),
           (le(9), le(9), h("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"))]
    assert all(x25519(k, u) == o for k, u, o in kat)
    assert x25519(kat[2][0], le(9)) == kat[3][1] and x25519(kat[3][0], le(9)) == kat[2][1]
    low = [0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
           39382357235489614581723060781553021112529911719440698176882885853963445705823, P - 1, P, P + 1]
    cases = [(k, u) for k, u, _ in kat]
    cases += [(os.urandom(32), le(u | t << 255)) for u in low for t in (0, 1)]
    cases += [(bytes([255 * t]) * 32, X25519PrivateKey.generate().public_key().public_bytes_raw()) for t in (0, 1)]
    for t in range(24):
        u = X25519PrivateKey.generate().public_key().public_bytes_raw()
        if t % 4 == 1: u = le(num(u) | 1 << 255)
        if t % 4 == 2: u = le(P + t)
        if t % 4 == 3: u = le(rnd())     # (half of these are on the twist)
        cases.append((os.urandom(32), u))
    out, xd = r.space(64), []
    for k, u in cases:
        r.call("copy", bss("E"), r.data(k), 32)
        i = r.call("xdh", out, r.data(u), dump=(out, 32), name="xdh: our share",  # (it shares the secret's division:
                   want=x25519(k, le(9)) if any(x25519(k, u)) else None)          # with a secret of zero it is not made)
        r.call("tnop", dump=(bss("R_X"), 32), want=x25519(k, u), name="xdh: the secret")
        xd.append((i, k, u))
    keep = [r.call("tkeepc", out, r.data(os.urandom(32)), 0, 0, 0, 0, 0, sym("xdh"),
                   s={19: rnd() % W, 20: rnd() % W, 21: rnd() % W, 22: rnd() % W, 23: rnd() % W}),
            r.call("tkeepc", 0, 0, 0, 0, 0, 0, 0, sym("ecinit"),
                   s={19: rnd() % W, 20: rnd() % W, 21: rnd() % W, 22: rnd() % W, 23: rnd() % W})]
    bad += r.run()
    if num(r.res[regc][2]) % P != regs[V("C")]:
        bad += 1
        print("FAIL register C", r.res[regc][2].hex())
    for i, name, f, want in inv:
        if num(r.res[i][2]) % f.m != want:
            bad += 1
            print("FAIL inv", name, r.res[i][2].hex())
    t25519, t256 = mach.table25519(), mach.table256()
    for i in range(64):
        for j in range(16):
            e = [num(r.res[te][2][128 * (16 * i + j) + 32 * k:][:32]) for k in range(3)]
            g = [num(r.res[tp][2][128 * (16 * i + j) + 32 * k:][:32]) for k in range(3)]
            if [x % P for x in e] != [x % P for x in t25519[i][j]]:
                bad += 1
                if bad < 4: print("FAIL TABE", i, j)
            if [x % ec.P256 for x in g] != [x % ec.P256 for x in list(t256[i][j]) + [R]]:  # (its doubling is not ec.py's)
                bad += 1
                if bad < 4: print("FAIL TABP", i, j)
    for i, k, u in xd:
        x0, fl, share = r.res[i]
        secret = x25519(k, u)
        if x0 != out + 32 or bool(fl & 4) != (secret == bytes(32)):
            bad += 1
            print("FAIL xdh: x0 or the flags", hex(x0), fl, secret.hex())
        if secret != bytes(32):          # (pyca refuses the others, as we do)
            theirs = X25519PrivateKey.from_private_bytes(k).exchange(X25519PublicKey.from_public_bytes(u))
            assert theirs == secret and X25519PrivateKey.from_private_bytes(k).public_key().public_bytes_raw() == x25519(k, le(9))
    assert sum(1 for i, k, u in xd if x25519(k, u) == bytes(32)) == 14
    for i in keep:
        if r.res[i][0]:
            bad += 1
            print("FAIL x19-x23 are not kept")

    # --- rand, stock, sign: with a generator (RNDR: -cpu max) ---
    r = Run()
    buf = r.space(128)
    rn = [r.call("rand", buf + 8, 0, n, dump=(buf, 8 * n + 16)) for n in (1, 2, 5, 13)]
    rl = [r.call("tnop", dump=(bss("RLAST"), 8))]
    for i in range(65):                  # the polling loop's steps: 64 nonces, then the divisions
        r.call("tnop", dump=(bss("POOLN"), 8), want=struct.pack("<2I", 0, 128 * i), name="POOLN, POOLFILL")
        r.call("tkeepc" if i % 8 == 0 else "stock", *([0] * 7 + [sym("stock")] if i % 8 == 0 else []),
               s={19: 19, 20: 20, 21: 21, 22: 22, 23: 23})
    r.call("tnop", dump=(bss("POOLN"), 8), want=struct.pack("<2I", 64, 0), name="POOLN, POOLFILL")
    pool = r.call("tnop", dump=(bss("POOL"), 64 * 128))
    sg = []
    for i in range(200):                 # (the stock runs out twice on the way)
        z = [bytes(32), b"\xff" * 32, le(ec.N256, 32)[::-1], le(ec.N256 - 1, 32)[::-1]][i] if i < 4 else os.urandom(32)
        r.call("tnop", dump=(bss("POOLN"), 4), want=struct.pack("<I", -i % 64 if i else 64), name="POOLN before sign %d" % i)
        sg.append((r.call("tkeepc" if i % 50 == 7 else "sign", 0, r.data(z), 0, 0, 0, 0, 0, sym("sign"),
                          s={19: 19, 20: 20, 21: 21, 22: 22, 23: 23}), z))
        sg[-1] += (r.call("tnop", dump=(bss("R_X"), 64)),)
    bad += r.run(cpu="max")
    seen = set()
    for i, n in zip(rn, (1, 2, 5, 13)):
        x0, fl, b = r.res[i]
        words = struct.unpack("<%dQ" % (n + 2), b)
        if x0 != buf + 8 + 8 * n or words[0] or words[-1] or len(set(words[1:-1]) | seen) != len(seen) + n or 0 in words[1:-1]:
            bad += 1
            print("FAIL rand", n, b.hex())
        seen |= set(words[1:-1])
        last = words[-2]
    if num(r.res[rl[0]][2]) != last:
        bad += 1
        print("FAIL RLAST")
    pub, rs, first, made = key.public_key(), set(), set(), set()
    stock = r.res[pool][2]
    for j in range(64):                  # the stock, as the first 64 signatures find it: X, 1 / Z, R^2 / k
        x, zi, ki = (num(stock[128 * j + 32 * k:][:32]) for k in range(3))
        made.add(x * zi * zi * pow(R, -3, ec.P256) % ec.P256)
    for i, (c, z, o) in enumerate(sg):
        rr, ss = num(r.res[o][2][:32]), num(r.res[o][2][32:])
        try:
            assert 0 < rr < ec.N256 and 0 < ss < ec.N256 and (c is None or not r.res[c][0] or i % 50 != 7)
            pub.verify(utils.encode_dss_signature(rr, ss), z, EC.ECDSA(utils.Prehashed(hashes.SHA256())))
        except Exception as e:
            bad += 1
            if bad < 4: print("FAIL sign", i, type(e).__name__, hex(rr), hex(ss))
        if i < 64: first.add(rr)
        rs.add(rr)
    if first != made or len(first) != 64 or len(rs) != 200:
        bad += 1                         # (a nonce used twice would show as an r seen twice)
        print("FAIL nonces: %d r for 200 signatures, %d of the first 64 from the stock" % (len(rs), len(first & made)))

    # --- as many instructions whatever the secrets are: QEMU counts them (-icount), and with -cpu max the
    # counter that `tcnt` reads goes by them ---
    r = Run()
    out, cnt = r.space(64), {"xdh": [], "stock": [], "sign": []}
    def counted(n, *x):
        a = r.call("tcnt")
        r.call(n, *x)
        cnt[n].append((a, r.call("tcnt")))
    for k, u in [(bytes(32), le(9)), (b"\xff" * 32, le(P - 1)), (b"\xff" * 32, le(0)), (bytes(32), le(1))] \
            + [(os.urandom(32), os.urandom(32)) for _ in range(8)]:
        r.call("copy", bss("E"), r.data(k), 32)
        counted("xdh", out, r.data(u))
    for i in range(64): counted("stock")
    r.call("stock")
    for z in [bytes(32), b"\xff" * 32] + [os.urandom(32) for _ in range(30)]:
        counted("sign", 0, r.data(z))
    bad += r.run(cpu="max", more=("-icount", "shift=0"))
    for n, l in cnt.items():
        took = {r.res[b][0] - r.res[a][0] for a, b in l}
        if len(took) != 1:
            bad += 1
            print("FAIL %s: how long it takes depends on what it is given:" % n, sorted(took))
    return bad

def wire(frames, cap=0, lazy=0, block=0x44000000, wait=60):
    """`tnic` (test/drv.s) on virtio.s, with QEMU's virtio-net and this process at the other
    end of its wire (a pair of datagram sockets: a datagram is a frame). Every frame of up
    to 1514 bytes must come back with its addresses swapped and its other bytes one higher,
    in order, and nothing else; the notes must have each one's length and sum; MAC must be
    the device's. cap: the most buffers a queue gets (0: `nicinit`'s 256); lazy: see `tnic`.
    Returns failures."""
    mac = bytes.fromhex("525400123456")
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    want = [bytes(6) + mac + bytes(2)]          # `tnic` says when the card is ready: what comes before is lost
    want += [f[6:12] + f[:6] + bytes((b + 1) & 255 for b in f[12:]) for f in frames if len(f) <= 1514]
    notes = b"".join(struct.pack("<2I", len(f), sum(f)) for f in frames if len(f) <= 1514)
    r, got = Run(), []
    at = r.space(len(notes))
    r.call("tnic", block, cap, len(want) - 1, at, lazy, dump=(at, len(notes)), want=notes, name="notes")
    r.call("tnop", dump=(bss("MAC"), 6), want=mac, name="MAC")
    r.call("tnop", dump=(bss("TXK"), 1), want=b"\0", name="TXK")
    def during(p):
        ours.setblocking(False)
        sent, end = 0, time.time() + wait
        while len(got) < len(want) and time.time() < end:
            rd, wr, _ = select.select([ours], [ours] if got and sent < len(frames) else [], [], 0.05)
            try:
                if rd: got.append(ours.recv(4096))
                if wr: sent += ours.send(frames[sent]) > 0
            except BlockingIOError: pass
            if p.poll() is not None and not rd: break
        end = time.time() + 0.3                 # nothing more may come
        while time.time() < end and select.select([ours], [], [], 0.05)[0]: got.append(ours.recv(4096))
    bad = r.run(timeout=30, fds=[theirs.fileno()], during=during, qemu=[
        "-global", "virtio-mmio.force-legacy=false", "-netdev", "socket,id=n0,fd=%d" % theirs.fileno(),
        "-device", "virtio-net-device,netdev=n0,mac=" + mac.hex(":")])
    ours.close(); theirs.close()
    if r.res[0][0]: bad += 1; print("FAIL txbuf, txgo, txkick: %d registers or flags not kept" % r.res[0][0])
    if got != want:
        bad += 1
        n = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
        print("FAIL frames: %d back of %d, the first wrong one is %d" % (len(got), len(want), n))
    return bad

def test_virtio():
    """nicinit, nicrx, txbuf, txgo, txkick: frames of 60, 61, 1000, 1514 bytes; too long ones
    (1515, 2000: dropped by us; 3000: by the device) among them; 600 in a row, round rings
    of 256 and of 16 more than once, with the device told when nothing comes and only when
    all transmit buffers are its; 66,000 short ones, past the end of the rings' 16-bit counts."""
    f = lambda n: os.urandom(n)
    few = [f(60), f(61), f(1000), f(1514), f(1515), f(64), f(2000), f(3000), f(1514), f(14), f(59)]
    many = [f(random.choice((14, 60, 590, 1514, random.randint(14, 1514)))) for i in range(600)]
    long = [f(random.randint(14, 64)) for i in range(66000)]
    return (wire(few + many) + wire(many, lazy=1) + wire(many, cap=16) + wire(many + few, cap=16, lazy=1)
            + wire(long, lazy=1))

# --- TLS 1.3 (RFC 8446), as far as `handshake` goes: what a ClientHello is to k15's tls.asm (`verdict`),
# real clients (OpenSSL, by way of Python's ssl and memory BIOs), and a reader of our flight (`flight`) ---
def be(b, at, n=2): return int.from_bytes(b[at:at + n], "big")

def verdict(ch, hrr=False):
    """What tls.asm's `handshake` makes of the ClientHello message ch (hrr: the connection has asked for
    another one already): ("alert", why), ("hrr",) or ("hello", where the x25519 key is). Its checks, one by one."""
    n, m = len(ch), ch + bytes(700)      # (what lies behind the message is read in places, and decides nothing)
    tls13 = x25519 = False
    share = comp = None
    first = 41 + m[38]                   # the cipher suites, behind the session id and their length
    p = first + be(m, first - 2)
    if p < n:
        comp = p                         # the compression methods; behind them and a length: the extensions
        p += m[p] + 3
        while p + 4 <= n and p + 4 + be(m, p + 2) <= n:
            t, e = be(m, p), p + 4 + be(m, p + 2)
            if t in (43, 10):            # versions (a length of one byte), groups (of two): pairs up to the end
                q, want = (p + 5, b"\3\4") if t == 43 else (p + 6, b"\0\x1d")
                while q + 2 <= e:
                    if m[q:q + 2] == want:
                        if t == 43: tls13 = True
                        else: x25519 = True
                        break
                    q += 2
            elif t == 51:                # key shares: group, length, key
                q = p + 6
                while q + 36 <= e:
                    if m[q:q + 4] == b"\0\x1d\0\x20": share = q
                    q += 4 + be(m, q + 2)
            p = e
    pairs = min(be(m, first - 2), n - first) >> 1 if n > first else 0
    suite = any(m[first + 2 * i:first + 2 * i + 2] == b"\x13\x01" for i in range(pairs))
    if m[0] != 1: return ("alert", 10)
    if not tls13: return ("alert", 70)
    if m[38] > 32 or be(m, 1, 3) != n - 4: return ("alert", 50)
    if m[comp:comp + 2] != b"\1\0": return ("alert", 47)
    if not suite: return ("alert", 40)
    if share is not None: return ("hello", share + 4)
    if hrr or not x25519: return ("alert", 40)
    return ("hrr",)

def hrr_msg(ch):
    """The HelloRetryRequest for a ClientHello (tls.asm's `hrrmsg`)."""
    sid = ch[38:39 + ch[38]]
    return (bytes([2, 0, 0, 52 + ch[38] & 255, 3, 3]) + hashlib.sha256(b"HelloRetryRequest").digest() + sid
            + bytes.fromhex("130100 000c 002b00020304 00330002001d"))

def hkdf(secret, label, ctx=b"", n=32, whole=False):
    """HKDF-Expand-Label for n <= 32 bytes (whole: with the rest of the block they are cut from)."""
    info = struct.pack(">HB", n, 6 + len(label)) + b"tls13 " + label + bytes([len(ctx)]) + ctx
    return HM.new(secret, info + b"\1", "sha256").digest()[:32 if whole else n]

def records(b):
    """A stream of TLS records, as (type, the record with its header)."""
    out = []
    while b:
        n = 5 + be(b, 3)
        assert len(b) >= n, "a record is cut short"
        out.append((b[0], b[:n]))
        b = b[n:]
    return out

def flight(ch, out, secret, ours, before=b""):
    """Our flight `out` for the ClientHello message ch, read as a client reads it (RFC 8446), with an X25519
    secret that is the client's (ours = False) or the server's own (E, as `handshake` left it: ours = True).
    `before`: what the transcript has before ch. Every byte of it is accounted for, the certificate's key has
    signed, the Finished is right. Returns (server random, server share, C_KIV as it must be), or says what is wrong."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec as EC
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography import x509
    H = lambda b: hashlib.sha256(b).digest()
    sid, at = ch[38:39 + ch[38]], verdict(ch, bool(before))[1]
    (t1, sh), (t2, ccs), (t3, enc) = records(out)                # three records, no more
    assert (t1, t2, t3) == (22, 20, 23) and ccs == bytes.fromhex("140303000101"), "the records"
    sh = sh[5:]
    assert sh[:6] == b"\2" + (86 + len(sid) - 1).to_bytes(3, "big") + b"\3\3" and len(sh) == 90 + len(sid) - 1, "ServerHello's start"
    assert sh[38:38 + len(sid)] == sid, "session id"
    tail = sh[38 + len(sid):]
    assert tail[:19] == bytes.fromhex("130100 002e 002b00020304 00330024001d0020") and len(tail) == 51, "ServerHello's end"
    rnd, share = sh[6:38], tail[19:]
    key = X25519PrivateKey.from_private_bytes(secret)
    if ours: assert key.public_key().public_bytes_raw() == share, "our share is not E's"
    z = key.exchange(X25519PublicKey.from_public_bytes(ch[at:at + 32] if ours else share))
    zero = bytes(32)
    es = HM.new(zero, zero, "sha256").digest()
    hs = HM.new(hkdf(es, b"derived", H(b"")), z, "sha256").digest()
    tr = before + ch + sh
    shts, chts = hkdf(hs, b"s hs traffic", H(tr)), hkdf(hs, b"c hs traffic", H(tr))
    k, iv = hkdf(shts, b"key", n=16), hkdf(shts, b"iv", n=12)
    msgs = AESGCM(k).decrypt(iv, enc[5:], enc[:5])               # (record number 0)
    assert msgs[-1] == 22, "the sealed record's type"
    msgs = msgs[:-1]
    at = SYM["EECERT"][0] - SYM["_start"][0]                     # EECERT, as the image has it
    ee = open(build + "/kernel8.img", "rb").read()[at:at + sym("EECERT_LEN")]
    assert msgs[:len(ee)] == ee and ee[:6] == bytes.fromhex("080000020000") and ee[6] == 11, "EncryptedExtensions, Certificate"
    cv = msgs[len(ee):-36]
    n = len(cv) - 10
    assert cv[:10] == bytes([15, 0, 0, n + 6, 4, 3, 0, n + 2, 0x30, n]), "CertificateVerify's start"
    leaf = x509.load_pem_x509_certificate(open((os.environ.get("CERT") or "cert") + "/server.pem", "rb").read())
    signed = b" " * 64 + b"TLS 1.3, server CertificateVerify\0" + H(tr + ee)
    leaf.public_key().verify(cv[8:], signed, EC.ECDSA(hashes.SHA256()))      # (raises if it is not its signature;
    assert encode_dss_signature(*decode_dss_signature(cv[8:])) == cv[8:], "the signature's DER"  # as short as can be)
    fin = msgs[-36:]
    want = HM.new(hkdf(shts, b"finished"), H(tr + ee + cv), "sha256").digest()
    assert fin == b"\x14\0\0\x20" + want, "Finished"
    ms = HM.new(hkdf(hs, b"derived", H(b"")), zero, "sha256").digest()
    th = H(tr + msgs)
    sats, cats = hkdf(ms, b"s ap traffic", th), hkdf(ms, b"c ap traffic", th)
    kiv = b"".join(hkdf(x, b"key", n=16, whole=True) + hkdf(x, b"iv", n=12) for x in (sats, cats))
    return rnd, share, kiv, chts         # (C_KIV: 32 bytes where a key is, as `keys` writes them)

def tls_client(groups=None, suites=None, curve=None, tls12=False):
    """A real client: OpenSSL by way of Python's ssl, talking to memory: (connection, what it reads, what it
    writes). It trusts BUILD/ca.pem and expects the name in BUILD/name. curve: its one group (the ssl module's
    own call); groups, suites: lists as OpenSSL writes them, set through libssl itself, which the ssl module has
    no call for (None is returned where that can't be done: not CPython as we know it)."""
    import ctypes, ctypes.util, ssl, sysconfig
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if tls12: c.maximum_version = ssl.TLSVersion.TLSv1_2
    else: c.minimum_version = ssl.TLSVersion.TLSv1_3
    c.load_verify_locations(build + "/ca.pem")
    if curve: c.set_ecdh_curve(curve)
    if groups or suites:
        name = ctypes.util.find_library("ssl")
        if sys.implementation.name != "cpython" or sysconfig.get_config_var("Py_GIL_DISABLED") or not name: return None
        lib = ctypes.CDLL(name)                                  # (the SSL_CTX is the object's first member)
        p = ctypes.c_void_p.from_address(id(c) + 16).value
        lib.SSL_CTX_ctrl.restype, lib.SSL_CTX_ctrl.argtypes = ctypes.c_long, [ctypes.c_void_p, ctypes.c_int, ctypes.c_long, ctypes.c_char_p]
        lib.SSL_CTX_set_ciphersuites.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        if groups and lib.SSL_CTX_ctrl(p, 92, 0, groups) != 1: return None       # SSL_CTRL_SET_GROUPS_LIST
        if suites and lib.SSL_CTX_set_ciphersuites(p, suites) != 1: return None
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    return c.wrap_bio(i, o, server_hostname=open(build + "/name").read().strip()), i, o

def tls_step(client, data=b""):
    """The client is given data and goes on with its handshake: (what it wrote, whether the handshake is done).
    It raises what OpenSSL raises when it does not like what it got."""
    import ssl
    s, i, o = client
    i.write(data)
    try:
        s.do_handshake()
        return o.read(), True
    except ssl.SSLWantReadError:
        return o.read(), False

def client_hello(shares, sid=b"\x55" * 32, suites=b"\x13\x02\x13\x01", groups=(0x1d, 0x17), versions=b"\3\4",
                 pad=None, comp=b"\1\0", first=b""):
    """A ClientHello message of our own making: shares = [(group, key), ..]; pad: so many bytes of padding
    extension; first: extensions before the others."""
    ext = lambda t, b: struct.pack(">HH", t, len(b)) + b
    ks = b"".join(struct.pack(">HH", g, len(k)) + k for g, k in shares)
    e = first + ext(43, bytes([len(versions)]) + versions)
    e += ext(10, struct.pack(">H", 2 * len(groups)) + b"".join(struct.pack(">H", g) for g in groups))
    e += ext(51, struct.pack(">H", len(ks)) + ks)
    if pad is not None: e += ext(21, bytes(pad))
    body = b"\3\3" + os.urandom(32) + bytes([len(sid)]) + sid + struct.pack(">H", len(suites)) + suites + comp
    body += struct.pack(">H", len(e)) + e
    return b"\1" + len(body).to_bytes(3, "big") + body

class Shakes:
    """`handshake` calls in a Run, each for a connection slot of its own, and what they must have made."""
    def __init__(self, r):
        self.r, self.cases = r, []
        self.OB, self.N, self.TS = bss("OB"), sym("EECERT_LEN") + 384, sym("TSLOT")
    def add(self, ch, name, slot=None, prev=None, keep=False):
        """The ClientHello message ch for a new slot (slot: what it holds before, zeros if nothing is said), or
        for the slot of an earlier call (prev: its number). keep: through `tkeepc`, to see x19-x23 kept.
        Returns the call's number. (Behind the message lie zeros, behind the slot a fence.)"""
        r = self.r
        slot = bytes(self.TS) if slot is None else bytes(slot)
        at = r.data(slot + b"\xa5" * 32) if prev is None else self.cases[prev]["at"]
        x = (0, r.data(ch + bytes(320)), len(ch))
        if keep: c = r.call("tkeepc", *x, 0, 0, 0, 0, sym("handshake"), dump=(self.OB, self.N),
                            s={24: at, 19: 0x1919, 20: 0x2020, 21: 0x2121, 22: 0x2222, 23: 0x2323})
        else: c = r.call("handshake", *x, s={24: at}, dump=(self.OB, self.N))
        self.cases.append(dict(ch=ch, name=name, slot=slot, at=at, prev=prev, keep=keep, c=c,
                               s=r.call("tnop", dump=(at, self.TS + 32)), e=r.call("tnop", dump=(bss("E"), 32))))
        return len(self.cases) - 1
    def check(self):
        """After the run: each call against `verdict` and `flight`. Returns how many failed; each case has then
        kind ("alert", "hrr", "hello"), out (its flight), after (its slot) and, for a hello, rnd, share, kiv."""
        r, bad = self.r, 0
        FLG, FL2, ST, KIV, F_CLOSED, F_HRR = (sym(n) for n in ("C_FLG", "C_FL2", "C_ST", "C_KIV", "F_CLOSED", "F_HRR"))
        for c in self.cases:
            x0, _, out = r.res[c["c"]]
            after, e, ch = r.res[c["s"]][2], r.res[c["e"]][2], c["ch"]
            before = c["slot"] if c["prev"] is None else self.cases[c["prev"]]["after"][:self.TS]
            hrr = bool(before[FL2] & F_HRR)
            want = verdict(ch, hrr)
            if want[0] == "hello" and not any(x25519(e, ch[want[1]:want[1] + 32])): want = ("alert", 47)
            exp, fl = bytearray(before), b""
            try:
                if want[0] == "alert":
                    fl = bytes([21, 3, 3, 0, 2, 2, want[1]])     # fatal, and why; and we close
                    exp[FLG] |= F_CLOSED
                elif want[0] == "hrr":
                    fl = b"\x16\3\3\0" + bytes([56 + ch[38]]) + hrr_msg(ch)
                    exp[FL2] |= F_HRR                            # (the hash of this one, where the keys will be)
                    exp[KIV:KIV + 32] = hashlib.sha256(ch).digest()
                else:
                    n = 5 + out[4] + 6                           # three records: where the third ends
                    fl = out[:n + 5 + be(out, n + 3)]
                    pre = b"\xfe\0\0\x20" + before[KIV:KIV + 32] + hrr_msg(ch) if hrr else b""
                    c["rnd"], c["share"], c["kiv"], c["chts"] = flight(ch, fl, e, True, pre)
                    exp[KIV:KIV + 88] = c["kiv"]
                    exp[FL2] &= 0xf0
                    exp[ST:ST + 4] = struct.pack("<I", 1)
                assert out[:len(fl)] == fl, "the flight is " + out[:len(fl)].hex()
                assert x0 == (0 if c["keep"] else self.OB + len(fl)), "x0 (the flight's end, or x19-x23 kept)"
                assert after == bytes(exp) + b"\xa5" * 32, "the slot is " + after.hex()
            except Exception as err:
                bad += 1
                if bad < 6: print("FAIL handshake, %s: to be %s: %s: %s" % (c["name"], want, type(err).__name__, err))
            c["kind"], c["out"], c["after"] = want[0], fl, after
        return bad

def tls_parts():
    """derint, hrrmsg and thash, each by itself. Returns the failures' number."""
    r, look = Run(), []
    fence = lambda n: b"\xa5" * 16 + bytes(n) + b"\x5a" * 16
    for v in [0, 1, 0x7f, 0x80, 0xff, 0x100, 1 << 255, (1 << 256) - 1, (1 << 248) - 1, 0x80 << 240, 0x7f << 240, 1 << 247] \
            + [int.from_bytes(os.urandom(32), "little") >> 8 * (i % 4) for i in range(24)]:
        b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")             # (a zero byte in front, if the top bit is set)
        der, keep = b"\2" + bytes([len(b)]) + b, r.space(32)
        out, num = r.data(fence(len(der) + 2)), r.data(v.to_bytes(32, "little"))
        look.append((r.call("tkeep", out + 16, num, 0, 0, 0, 0, keep, sym("derint"), dump=(out, len(der) + 34)),
                     out + 16 + len(der), fence(0)[:16] + der, "derint %x" % v))
        r.call("tnop", dump=(keep, 8), want=struct.pack("<Q", num), name="derint keeps x1")
    for sid in (0, 1, 7, 32, 33, 255):                           # (hrrmsg does not judge the ClientHello)
        ch = client_hello([(29, os.urandom(32))], sid=os.urandom(sid))
        m = hrr_msg(ch)
        out = r.data(fence(len(m) + 2))
        look.append((r.call("hrrmsg", out + 16, s={22: r.data(ch)}, dump=(out, len(m) + 34)), out + 16 + len(m),
                     fence(0)[:16] + m, "hrrmsg %d" % sid))       # (x22 = the ClientHello)
    tr, TR = os.urandom(6000), bss("TR")                         # a transcript that grows, and one that begins again
    r.call("copy", TR, r.data(tr), len(tr))
    for start in (0, 1):
        r.call("copy", bss("TSH"), bss("HT"), 32)
        r.call("copy", bss("TPOS"), r.data(struct.pack("<Q", TR)), 8)
        for n in [0, 0, 1, 55, 56, 63, 64, 64, 65, 119, 120, 127, 128, 129, 191, 192, 1000, 1023, 1024, 1024, 4999, 5000, 6000][start:]:
            r.call("thash", 0, 0, 0, 0, TR + n, dump=(bss("SLOTS", 128 + sym("S_TH")), 32),
                   want=hashlib.sha256(tr[:n]).digest(), name="thash %d" % n)
    bad = r.run()
    for i, end, want, name in look:
        x0, _, got = r.res[i]
        if x0 != end or got[:len(want)] != want or got[len(want) + 2:] != b"\x5a" * 16:
            bad += 1
            print("FAIL %s: x0 = %x for %x\n  got  %s\n  want %s" % (name, x0, end, got.hex(), want.hex()))
    return bad

def tls_cases(sh, real):
    """Hellos of our own making, cut ones and damaged ones, for `Shakes.check` to judge. real: a real client's."""
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    pub = lambda: X25519PrivateKey.generate().public_key().public_bytes_raw()
    KIV, FL2, FLG, F_HRR = (sym(n) for n in ("C_KIV", "C_FL2", "C_FLG", "F_HRR"))
    def slot(junk, hrr=True):            # a slot that holds things (junk), and has asked for another hello (hrr)
        s = bytearray(os.urandom(sh.TS) if junk else bytes(sh.TS))
        s[sym("C_ST"):sym("C_ST") + 4] = bytes(4)
        s[FL2], s[FLG] = s[FL2] & ~F_HRR | F_HRR * hrr, s[FLG] & ~sym("F_CLOSED")
        return s
    X, big = (29, pub()), (0x11ec, os.urandom(1216))
    le = lambda v: v.to_bytes(32, "little")
    P = 2 ** 255 - 19
    own = [("sid %d" % n, dict(sid=os.urandom(n))) for n in (0, 1, 16, 31, 32, 33, 200, 255)]
    own += [("pad %d" % n, dict(pad=n)) for n in range(70)]      # (every place of the transcript's end in a block)
    own += [("pad %d" % n, dict(pad=n)) for n in (700, 2000, 3600)]
    own += [(n, dict(shares=s)) for n, s in (
        ("a big share first", [big, X]), ("a big share last", [X, big]), ("two x25519 shares", [X, (23, os.urandom(65)), (29, pub())]),
        ("no share", []), ("a share of 31 bytes", [(29, os.urandom(31))]), ("a share of 33 bytes", [(29, os.urandom(33))]),
        ("00 1d 00 20 inside another share", [(0x11ec, os.urandom(600) + b"\0\x1d\0\x20" + os.urandom(612))]),
        ("00 1d 00 20 inside another share, and ours", [(0x11ec, os.urandom(600) + b"\0\x1d\0\x20" + os.urandom(612)), X]))]
    own += [("order %d" % i, dict(shares=[(29, le(u))])) for i, u in enumerate(     # points of small order: no secret
        [0, 1, 325606250916557431795983626356110631294008115727848805560023387167927233504,
         39382357235489614581723060781553021112529911719440698176882885853963445705823, P - 1, P, P + 1, (1 << 255) + 1])]
    own += [(n, kw) for n, kw in (
        ("no tls 1.3", dict(versions=b"\3\3")), ("tls 1.3 last", dict(versions=b"\x7f\x1c\3\3\3\4")),
        ("03 04 across two versions", dict(versions=b"\0\3\4\3")), ("no x25519 group, a share", dict(groups=(23, 24))),
        ("no x25519 group, no share", dict(groups=(23, 24), shares=[(23, os.urandom(65))])),
        ("x25519 last of the groups, no share", dict(groups=(23, 24, 0x11ec, 29), shares=[(23, os.urandom(65))])),
        ("00 1d across two groups", dict(groups=(0x1700, 0x1d17), shares=[])),
        ("a compression method", dict(comp=b"\1\1")), ("two compression methods", dict(comp=b"\2\0\1")),
        ("no compression methods", dict(comp=b"\0")), ("only our suite", dict(suites=b"\x13\1")),
        ("our suite last", dict(suites=os.urandom(2 * 40) + b"\x13\1")), ("not our suite", dict(suites=b"\x13\2\x13\3\xc0\x2b")),
        ("no suites", dict(suites=b"")), ("13 01 across two suites", dict(suites=b"\0\x13\1\0")),
        ("suites of odd length", dict(suites=b"\x13\2\x13\1\x13")), ("13 01 in half a suite", dict(suites=b"\x13\2\x13")),
        ("extensions before", dict(first=struct.pack(">HH", 0, 9) + os.urandom(9) + struct.pack(">HH", 0xff01, 1) + b"\0")))]
    hellos = []
    for name, kw in own:
        kw.setdefault("shares", [X])
        ch = client_hello(**kw)
        hellos.append(ch)
        sh.add(ch, name)
        if name[:4] in ("sid ", "no s", "orde", "a sh") or name in ("pad 3", "pad 40", "a big share first"):
            sh.add(ch, name + ", asked before", slot=slot(name[:4] != "sid "))
    good = hellos[8]
    sh.add(good, "a slot with things in it", slot=slot(True, False))
    sh.add(b"\2" + good[1:], "not a ClientHello")
    for d in (-1, 1, 256, -4):
        sh.add(good[:1] + (len(good) - 4 + d).to_bytes(3, "big") + good[4:], "a length %d off" % d)
    def lengths(ch):                     # where a well-formed hello has its lengths
        p = 39 + ch[38]
        at, p = [1, 2, 3, 38, p, p + 1], p + 2 + be(ch, p)
        at, p = at + [p, p + 1 + ch[p], p + 2 + ch[p]], p + 3 + ch[p]
        while p < len(ch):
            t, n = be(ch, p), be(ch, p + 2)
            at += [p + 2, p + 3] + [p + 4] * (t in (43, 10, 51)) + [p + 5] * (t in (10, 51))
            q = p + 6
            while t == 51 and q < p + 4 + n:
                at, q = at + [q + 2, q + 3], q + 4 + be(ch, q + 2)
            p += 4 + n
        return at
    rnd = __import__("random").SystemRandom()
    for src, what in ((real, "a real hello"), (good, "ours")):
        for n in range(len(src)):        # cut short; and then with the length it says made right
            sh.add(src[:n], "%s, cut to %d" % (what, n))
            if n >= 4 and n % 3 == 0:
                sh.add(src[:1] + (n - 4).to_bytes(3, "big") + src[4:n], "%s, cut to %d, its length made right" % (what, n))
        for at in lengths(src):          # each byte of a length: other numbers
            for v in {0, 1, 0x7f, 0x80, 0xff, src[at] - 1 & 255, src[at] + 1 & 255, src[at] + 2 & 255, rnd.randrange(256)} - {src[at]}:
                sh.add(src[:at] + bytes([v]) + src[at + 1:], "%s, byte %d = %d" % (what, at, v), slot=slot(False, v % 5 == 0))
        for i in range(160):             # any one byte: another
            at = rnd.randrange(len(src))
            v = src[at] ^ rnd.randrange(1, 256)
            sh.add(src[:at] + bytes([v]) + src[at + 1:], "%s, byte %d = %d" % (what, at, v), slot=slot(False, i % 8 == 0))

def tls_keys(done):
    """The keys `handshake` left in each slot are the ones its client has: what `seal` makes under ours (records
    0 and 1) the client reads, and what the client writes first `open` takes under the client's. done: (client,
    case, name). Returns the failures' number."""
    r, KIV, look, bad = Run(), sym("C_KIV"), [], 0
    for cl, c, name in done:
        kiv = c["after"][KIV:KIV + 88]                           # ours, then the client's: key | iv, 44 bytes each
        ours, theirs = r.data(kiv[:44]), r.data(kiv[44:])
        says = [b"HTTP/1.1 200 OK\r\n\r\n" + os.urandom(50), os.urandom(1500)]
        recs = []
        for num, m in enumerate(says):
            out = r.space(len(m) + 22)
            recs.append(r.call("seal", out, r.data(m + bytes(16)), len(m), num, 23, s={19: ours}, dump=(out, len(m) + 22)))
        asks = b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\n\r\n"
        cl[0].write(asks)
        (t, rec), = records(cl[2].read())                        # the client's record number 0
        out = r.space(len(rec) + 16)
        got = r.call("open", out, r.data(rec[5:] + bytes(16)), len(rec) - 21, 0, s={19: theirs}, dump=(out, len(rec) - 21))
        look.append((cl, name, says, recs, asks, got))
    bad = r.run()
    for cl, name, says, recs, asks, got in look:
        try:
            for m, i in zip(says, recs):
                cl[1].write(r.res[i][2])
                assert cl[0].read(len(m) + 1) == m, "the client reads something else"
            fl, text = r.res[got][1], r.res[got][2]
            assert fl & 5 == 1 and text == asks + b"\x17", "`open` does not take the client's record"
        except Exception as err:
            bad += 1
            print("FAIL tls keys, %s: %s: %s" % (name, type(err).__name__, err))
    return bad

def test_tls():
    """derint, hrrmsg, thash; `handshake` with real clients (OpenSSL): they accept our flight (the chain, the
    signature, the Finished) and end up with the keys in the slot (`seal` and `open` under them); what it
    refuses, and how; a HelloRetryRequest and the handshake after it; hellos of our own making and damaged
    ones against tls.asm's checks (`verdict`) and a client's reading of the flight (`flight`)."""
    import ssl
    bad = tls_parts()
    r = Run()
    r.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym("secrets"))
    sh, live = Shakes(r), []
    def real(name, **kw):
        """A real client's first ClientHello: (the client, the message), or None."""
        cl = tls_client(**kw)
        if cl is None: return print("     (tls: %s is left out: OpenSSL can't be told here)" % name)
        (t, rec), = records(tls_step(cl)[0])
        return cl, rec[5:]
    def fail(what, err=""):
        nonlocal bad
        bad += 1
        print("FAIL tls, %s%s" % (what, err and ": %s: %s" % (type(err).__name__, err)))
    # Clients we serve; one hello three times (each time another random and another share); clients we
    # can't serve; one that has x25519 but sends no share for it. Then the hellos that no client sends.
    for name, kw in (("x25519 alone", dict(curve="X25519")), ("default", {}), ("default again", {}),
                     ("shares for p-256 and x25519", dict(groups=b"*P-256:*X25519")),
                     ("shares for x448, x25519 and p-256", dict(groups=b"*X448:*X25519:*P-256"))):
        x = real(name, **kw)
        if x: live.append((x[0], sh.add(x[1], name, keep=name == "default again"), name))
    first = sh.cases[0]["ch"]
    again = [sh.add(first, "the same hello once more")]
    no = []
    for name, why, kw in (("only chacha20", "HANDSHAKE_FAILURE", dict(suites=b"TLS_CHACHA20_POLY1305_SHA256")),
                          ("only p-256", "HANDSHAKE_FAILURE", dict(curve="prime256v1")),
                          ("tls 1.2", "PROTOCOL_VERSION", dict(tls12=True))):
        x = real(name, **kw)
        if x: no.append((x[0], sh.add(x[1], name, keep=name == "only p-256"), name, why))
    asks = real("x25519 without a share", groups=b"P-256:X25519")
    if asks: asks += (sh.add(asks[1], "x25519 without a share", keep=True),)
    tls_cases(sh, first)
    bad += r.run(cpu="max") + sh.check()
    kinds = [c["kind"] for c in sh.cases]
    print("     (tls: %d hellos: %d served, %d asked for another, %d refused)"
          % (len(kinds), kinds.count("hello"), kinds.count("hrr"), kinds.count("alert")))
    for i, c in enumerate(sh.cases[:len(live) + 1 + len(no)]):   # (what a real client's hello is to be)
        if c["kind"] != ("hello" if i <= len(live) else "alert"): fail(c["name"] + " is " + c["kind"])
    served = [c for c in sh.cases if c["kind"] == "hello" and "rnd" in c]
    if len({c["rnd"] for c in served}) != len(served) or len({c["share"] for c in served}) != len(served):
        fail("a server random or a key share is there twice")
    done = []                            # (clients whose handshake is done, and the slots they talk to)
    for cl, i, name in live:             # the client takes the flight (chain, signature, Finished), and answers
        try:
            out, ok = tls_step(cl, sh.cases[i]["out"])
            assert ok and [t for t, _ in records(out)] == [20, 23], "the client's Finished"
            done.append((cl, sh.cases[i], name))
        except Exception as err: fail(name, err)
    for cl, i, name, why in no:          # the client is told why not
        try:
            tls_step(cl, sh.cases[i]["out"])
            fail(name + ": the client goes on")
        except ssl.SSLError as err:
            if why not in str(err.reason): fail(name, err)
    # The client that is asked for another hello takes our request and sends one (behind a ChangeCipherSpec).
    # A second run: its first hello again, for a slot that is then as the first run left its slot, and on that
    # slot the second hello: the flight is for a transcript that begins with the first one's hash and our request.
    if asks:
        try:
            cl, _, i = asks
            assert sh.cases[i]["kind"] == "hrr", "no HelloRetryRequest"
            out, ok = tls_step(cl, sh.cases[i]["out"])
            assert not ok and [t for t, _ in records(out)] == [20, 22], "the client's second hello"
            r2 = Run()
            r2.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym("secrets"))
            sh2 = Shakes(r2)
            a = sh2.add(sh.cases[i]["ch"], "x25519 without a share, again")
            b = sh2.cases[sh2.add(records(out)[1][1][5:], "the hello we asked for", prev=a, keep=True)]
            bad += r2.run(cpu="max") + sh2.check()
            assert sh2.cases[a]["after"] == sh.cases[i]["after"] and b["kind"] == "hello", "the second run"
            out, ok = tls_step(cl, b["out"])
            assert ok and [t for t, _ in records(out)] == [23], "the client's Finished"
            done.append((cl, b, "after a HelloRetryRequest"))
        except Exception as err: fail("x25519 without a share", err)
    return bad + tls_keys(done)

# ---- seg.s, send.s, request.s ---------------------------------------------------------------
N_, Z_, C_, V_ = 8, 4, 2, 1              # the flags, as `Run.res` has them
TXV = 0x41f00000                         # test/drv.s: where the frames a routine sends go
JUNK = 0x5555555555555555                # what its `txbuf` and `txgo` leave in x16, x17
KEEP = {19: 0x1919, 20: 0x2020, 21: 0x2121, 22: 0x2222}   # x19-x22 before a call, and after it
u32 = lambda x: x & 0xffffffff

def regs(r, fn, *x, s={}, **kw):
    """fn(x0..x6) through `tregs`. Returns the call's number and that of the registers it
    left: `reg(r, j)` = x0-x6, x19-x22 (the test gives x19-x22 values that must come back)."""
    keep = r.space(96)
    s = {**KEEP, **s, 23: keep}
    i = r.call("tregs", *(list(x) + [0] * (7 - len(x))), sym(fn), s=s, **kw)
    return i, r.call("tnop", dump=(keep, 88), name="registers")
def reg(r, j):
    v = struct.unpack("<11Q", r.res[j][2])
    return dict(zip(list(range(7)) + [19, 20, 21, 22], v))
def kept(r, j, s={}, but=()):
    """x19-x22 as the test gave them (s: those it gave otherwise; but: those it may change)?"""
    v = reg(r, j)
    return all(v[n] == s.get(n, KEEP[n]) for n in KEEP if n not in but)
def poke(r, at, b):
    """b into memory at `at`, when the calls get there."""
    r.call("copy", at, r.data(b), len(b), name="poke")
def inet(b):
    """The Internet checksum of b, as it lies in memory."""
    b = bytes(b) + bytes(len(b) % 2)
    s = sum(struct.unpack("<%dH" % (len(b) // 2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
def sends(r, fn, *x, n=4, s={}):
    """fn(x0..x6) through `tregs`, with a place for the n frames it may send (test/drv.s:
    `txbuf`, `txgo`): each in 2 KiB, its length before it. Returns the numbers of the call, of
    its registers (`reg`) and of its frames (`sent`)."""
    if not hasattr(r, "fa"): r.fa = r.space(2048 * 8)
    r.call("tfill", r.fa, r.fa + 2048 * n, 0xeeeeeeeeeeeeeeee)
    poke(r, TXV, struct.pack("<Q", r.fa))
    i, j = regs(r, fn, *x, s=s)
    return i, j, r.call("tnop", dump=(r.fa, 2048 * n), name="frames")
def sent(r, i):
    """The frames in the place that call i dumped: [(frame, what lies behind it in its 2 KiB)]."""
    out, d = [], r.res[i][2]
    for o in range(0, len(d), 2048):
        n = struct.unpack_from("<Q", d, o)[0]
        if n == 0xeeeeeeeeeeeeeeee: break
        out.append((d[o + 8:o + 8 + n], d[o + 8 + n:o + 2048]))
    return out

def frame_came(r):
    """A frame that came, in FR (its first 64 bytes: all there is of it for what we test)."""
    fr = os.urandom(12) + b"\x08\x00\x45" + os.urandom(1500)   # (all of it is somebody's bytes: none may come back)
    poke(r, bss("FR_OFF"), fr[:64])
    return fr
def segment(mac, f, rest, fr, seq, ack, flags, data, syn=False):
    """Is f the segment with these numbers, flags and bytes, for the sender of fr (and nothing
    written behind it)?"""
    if len(f) != 54 + len(data) or rest != b"\xee" * len(rest): return False
    ip, tcp = f[14:34], f[34:]
    ok = f[:14] == fr[6:12] + mac + b"\x08\x00"
    ok &= ip[:2] == b"\x45\x00" and ip[2:4] == struct.pack(">H", len(f) - 14) and ip[4:10] == b"\0\0\x40\0\x40\x06"
    ok &= inet(ip) == 0 and ip[12:16] == fr[30:34] and ip[16:20] == fr[26:30]
    ok &= tcp[:4] == fr[36:38] + fr[34:36] and tcp[4:12] == struct.pack(">II", u32(seq), u32(ack))
    ok &= tcp[12] == (5 + (len(data) // 4 if syn else 0)) << 4 and tcp[13] == flags
    ok &= tcp[14:16] == b"\xff\xff" and tcp[18:20] == b"\0\0" and tcp[20:] == data
    return ok and inet(ip[12:20] + struct.pack(">HH", 6, len(tcp)) + tcp) == 0
def tlsrec(kiv, num, pt, typ=23):
    """The TLS 1.3 record (RFC 8446, 5.2 and 5.3) for pt under key | iv as a slot has them."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    kiv = bytes(kiv)
    nonce = kiv[32:40] + bytes(a ^ b for a, b in zip(kiv[40:44], struct.pack(">I", u32(num))))
    hdr = b"\x17\x03\x03" + struct.pack(">H", len(pt) + 17)
    return hdr + AESGCM(kiv[:16]).encrypt(nonce, pt + bytes([typ]), hdr)
def site():
    """The packed site (tools/pack.py), and its response table: [(offset, length, head's
    length, flags)], up to where the first response's bytes begin."""
    b = open(build + "/site.bin", "rb").read()
    at = sym("AT_OFF")
    n = (struct.unpack_from("<I", b, at)[0] - at) // 16
    t = [struct.unpack_from("<4I", b, at + 16 * i) for i in range(n)]
    return b, t[:next((i for i, e in enumerate(t) if i and (e[0] == 0 or e[0] + e[1] > len(b) or e[2] > e[1])), n)]

def test_seg():
    """seg.s: `csum` against the checksum's definition; `tcp_seg`'s frames, field by field, and
    how `tcp_send` cuts; early segments; handshake buffers; port 80's answer."""
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1
        if bad <= 8: print("FAIL seg: " + what)
    # csum: every length around a multiple of eight, every alignment, any bytes behind
    rnd = os.urandom
    for n in list(range(0, 81)) + [127, 128, 129, 255, 256, 1459, 1460, 1461, 1500, 2047]:
        for k in range(4 if n > 80 else 8):
            b = (rnd(n), b"\xff" * n, bytes(n), rnd(n))[k % 4]
            if k % 4 == 3 and n >= 2:        # one that has its own checksum in it, as a packet has
                at = (n // 2 - 1) & ~1
                b = b[:at] + bytes(2) + b[at + 2:]
                b = b[:at] + struct.pack("<H", inet(b)) + b[at + 2:]
                assert inet(b) == 0
            a = r.data(rnd(8 + k) + b + (b"\xff" * 16 if k & 1 else rnd(16))) + 8 + k
            i, j = regs(r, "csum", 0x70, a, n)
            checks.append((lambda i=i, j=j, a=a, n=n, b=b, k=k: (
                reg(r, j)[4] == inet(b) and reg(r, j)[1] == a and reg(r, j)[2] == n and kept(r, j)
                or fail("csum of %d bytes (case %d): %x, not %x" % (n, k, reg(r, j)[4], inet(b))))))
    # tcp_seg: a frame that came, and what goes back for it
    mac = rnd(6)
    poke(r, bss("MAC"), mac)
    came, frame = (lambda: frame_came(r)), (lambda *a, **k: segment(mac, *a, **k))
    synopt = bytes([2, 4, 1460 >> 8, 1460 & 255, 1, 3, 3, 0])
    r.call("tnop", dump=(ro("SYNOPT"), 8), want=synopt, name="SYNOPT")
    hi = lambda x: x | struct.unpack("<I", rnd(4))[0] << 32      # (what is above a 32-bit value is not looked at)
    for n, flags in [(n, f) for n in (0, 1, 2, 3, 5, 8, 13, 100, 536, 1459, 1460) for f in (0x10, 0x18, 0x19)] + \
                    [(0, 0x04), (0, 0x14), (0, 0x11), (4, 0x12), (8, 0x12)]:
        fr, data = came(), synopt[:n] if flags & 2 else rnd(n)
        seq, ack = struct.unpack("<II", rnd(8))
        src = ro("SYNOPT") if flags & 2 else r.data(data + rnd(8))
        i, j, k = sends(r, "tcp_seg", ack, src, n, hi(seq), hi(flags), s={24: 0x24})   # (ack: 32 bits, as w0)
        checks.append(lambda j=j, k=k, a=(fr, seq, ack, flags, data, flags & 2 != 0), n=n, flags=flags: (
            len(sent(r, k)) == 1 and frame(*sent(r, k)[0], *a) and kept(r, j, but=(19,))
            or fail("tcp_seg: %d bytes, flags %x" % (n, flags))))
    # tcp_send: the same, cut into the client's segments; who waits for an ack (F_DEFER)
    MSS = struct.unpack("<4H", open(build + "/kernel8.img", "rb").read()[ro("MSSTAB") - LOAD - 0x80000:][:8])
    assert MSS == (216, 536, 1220, 1440)
    for m, mss in enumerate(MSS):
        for n in (0, 1, mss - 1, mss, mss + 1, 2 * mss, 2 * mss + 7, 3 * mss + 1):
            for flags, defer in ((0x10, 0), (0x10, 2), (0x18, 0), (0x18, 2), (0x11, 2), (0x19, 0), (0x19, 2)):
                fr, data, flg = came(), rnd(n), m << 2 | defer | (0xe1 & rnd(1)[0])
                seq, nxt = struct.unpack("<II", rnd(8))
                slot = r.data(rnd(4) + b"\x12\x34" + bytes([flg]) + rnd(1) + struct.pack("<I", nxt) + rnd(116))
                i, j, k = sends(r, "tcp_send", 0x70, r.data(data), n, hi(seq), flags, s={24: slot})
                g = r.call("tnop", dump=(slot + sym("C_FLG"), 1), name="C_FLG")
                if flags & 1 or n: flg = flg & ~2 | (2 if n > mss and not flags & 1 else 0)   # (seg.asm, `tcp_send`)
                ack, cut = nxt - (flg >> 1 & 1), [data[o:o + mss] for o in range(0, max(n, 1), mss)]
                want = [(fr, seq + o * mss, ack, flags if o == len(cut) - 1 else 0x10, c) for o, c in enumerate(cut)]
                checks.append(lambda j=j, k=k, g=g, want=want, flg=flg, t=(mss, n, flags, defer): (
                    len(sent(r, k)) == len(want) and all(frame(*f, *w) for f, w in zip(sent(r, k), want))
                    and r.res[g][2][0] == flg and kept(r, j, but=(19,)) or fail("tcp_send: mss %d, %d bytes, flags %x, F_DEFER %d" % t)))
    # respond: port 80's page, and nothing else touched
    p80, buf, can = open(build + "/page80.bin", "rb").read(), r.data(b"\xa5" * 16384), [0x1111 * k for k in range(1, 7)]
    assert len(p80) == sym("P80_LEN") and len(p80) < 16000
    i, j = regs(r, "respond", buf + 32, *can, dump=(buf, len(p80) + 64), name="respond",
                want=b"\xa5" * 32 + p80 + b"\xa5" * 32)
    checks.append(lambda i=i, j=j, can=can: r.res[i][0] == buf + 32 + len(p80) and [reg(r, j)[k] for k in range(1, 7)] == can
                  and kept(r, j) or fail("respond: x0 or what it keeps"))
    # ooent, oohold: four places; a client's segment stays unless an earlier one of its own comes
    junk = rnd(4 * 2048)
    oo, place = r.data(junk), [bytearray(bytes(16) + junk[2048 * k + 16:2048 * k + 2048]) for k in range(4)]
    for k in range(4): poke(r, oo + 2048 * k, bytes(16))        # (nobody's; what else is there is junk)
    poke(r, bss("OOBASE"), struct.pack("<Q", oo))
    poke(r, bss("HSMASK"), struct.pack("<I", 3))
    tags = [struct.unpack("<I", rnd(4))[0] & ~3 | k for k in (0, 1, 1, 2, 3)]   # (two clients share place 1)
    for t, (c, seq, n, fin) in enumerate([(0, 1000, 5, 0), (0, 1000, 9, 1), (0, 1001, 3, 0), (0, 999, 2032, 0), (1, 5, 1, 1),
                                          (2, 2**31 + 7, 1460, 0), (1, 9, 0, 1), (1, 2**32 - 100, 77, 0), (1, 2**31, 6, 1),
                                          (3, 0, 0, 0), (4, 2**32 - 1, 1, 0), (4, 0, 2, 1), (4, 2**32 - 2, 3, 0)]):
        data, tag, fl = rnd(n), tags[c], rnd(1)[0] & 0xfe | fin
        poke(r, bss("HKO", 12), struct.pack("<I", tag))
        poke(r, bss("FR_OFF", sym("P_SEQ")), struct.pack("<I", seq))
        poke(r, bss("FR_OFF", sym("P_FL")), bytes([fl]))
        at, p = oo + 2048 * (tag & 3), place[tag & 3]
        e, je = regs(r, "ooent", 0xaaaa, 0xbbbb, 0xcccc)
        own = struct.unpack_from("<I", p)[0] == tag
        i, j = regs(r, "oohold", 0xaaaa, r.data(data + rnd(8)), n, 0, 0xbbbb)
        if not own or (seq - struct.unpack_from("<I", p, 4)[0]) & 2**31:   # (seg.asm, `oohold`)
            p[:16 + n] = struct.pack("<4I", tag, seq, n, fin) + data
        k = r.call("tnop", dump=(at, 2048), want=bytes(p), name="oohold %d: the place" % t)
        checks.append(lambda t=t, e=e, je=je, i=i, j=j, at=at, own=own: (
            reg(r, je)[3] == at and bool(r.res[e][1] & Z_) == own and [reg(r, je)[x] for x in (0, 1, 2)] == [0xaaaa, 0xbbbb, 0xcccc]
            and reg(r, j)[4] == 0xbbbb and kept(r, j) and kept(r, je) or fail("oohold %d" % t)))
    # hsbuf, hsnew: four handshake buffers and the slots that own them (seg.asm, for one processor)
    HS, C_HS = sym("HS_SHIFT"), sym("C_HS")
    hs, sl, nxt = r.data(rnd(4 << HS)), r.data(bytes(8 * 128)), 0xfffffffe
    poke(r, bss("HSP"), struct.pack("<Q", hs))
    poke(r, bss("HSNEXT"), struct.pack("<I", nxt))
    owner, c_hs, c_ip = [0] * 4, [0] * 8, [0] * 8
    for k in range(4): poke(r, hs + (k << HS), bytes(8))
    can = [0xa0a0, 0xa1a1, 0xa2a2, 0xa3a3, 0xa4a4]
    def slot_is(k, ip=None, hsn=None):
        if ip is not None:
            c_ip[k] = ip
            poke(r, sl + 128 * k, struct.pack("<I", ip))
        if hsn is not None:
            c_hs[k] = hsn
            poke(r, sl + 128 * k + C_HS, struct.pack("<H", hsn))
    def hsbuf(k, t):
        i, j = regs(r, "hsbuf", *can, s={24: sl + 128 * k})
        has = c_hs[k] and owner[c_hs[k] - 1] == sl + 128 * k
        checks.append(lambda i=i, j=j, has=has, at=hs + (c_hs[k] - 1 << HS), s={19: 0}: (
            bool(r.res[i][1] & C_) != bool(has) and (not has or reg(r, j)[19] == at) and [reg(r, j)[x] for x in range(5)] == can
            and all(reg(r, j)[x] == KEEP[x] for x in (20, 21, 22)) or fail("hsbuf " + t)))
    def hsnew(k, t):
        nonlocal nxt
        i, j = regs(r, "hsnew", *can, s={24: sl + 128 * k})
        for _ in range(16):
            b, nxt = nxt & 3, u32(nxt + 1)
            o = (owner[b] - sl) // 128 if owner[b] else None
            if o is None or c_hs[o] != b + 1 or c_ip[o] == 0: break
        owner[b], c_hs[k] = sl + 128 * k, b + 1
        g = r.call("tnop", dump=(hs + (b << HS), 16), want=struct.pack("<QQ", owner[b], 0), name="hsnew %s: the buffer" % t)
        r.call("tnop", dump=(sl + 128 * k + C_HS, 2), want=struct.pack("<H", b + 1), name="hsnew %s: C_HS" % t)
        r.call("tnop", dump=(bss("HSNEXT"), 4), want=struct.pack("<I", nxt), name="hsnew %s: HSNEXT" % t)
        checks.append(lambda i=i, j=j, at=hs + (b << HS): (
            reg(r, j)[19] == at and [reg(r, j)[x] for x in range(5)] == can
            and all(reg(r, j)[x] == KEEP[x] for x in (20, 21, 22)) or fail("hsnew " + t)))
    for k in range(8): slot_is(k, ip=0x0a000001 + k)
    hsbuf(0, "of a slot without")
    for k in range(4):
        hsnew(k, "free %d" % k)
        hsbuf(k, "of its owner %d" % k)
        poke(r, hs + (k << HS) + 8, rnd(8))                     # (a flight's length, and junk)
    hsnew(4, "all in use: the 16th")
    hsbuf(4, "of the one who took it")
    for k in range(4): hsbuf(k, "after another took one %d" % k)
    slot_is(1, hsn=0)                                           # (slot 1 let go of its buffer)
    slot_is(2, ip=0)                                            # (slot 2 is free)
    hsnew(5, "one let go")
    hsnew(6, "one whose owner is free")
    hsnew(7, "in use again: the 16th")
    slot_is(3, hsn=c_hs[0])                                     # (names another's buffer: its own is free)
    hsnew(1, "one whose owner names another")
    for k in range(8): hsbuf(k, "at the end %d" % k)
    bad += r.run()
    for c in checks: c()
    return bad

CF = dict(IP=4, PORT=2, FLG=1, AGE=1, NXT=4, SND=4, ACK=4, ST=4, SR=4, RS=4, AS=2, HS=2, LEN=2, FL2=1, CW=1)
MSS = (216, 536, 1220, 1440)             # os.s, MSSTAB (test_seg sees that it says so)
def slot(b=None, **f):
    """A TLS connection's slot (random where nothing is said), with these fields (os.s, C_*)."""
    b = bytearray(b or os.urandom(128))
    for k, v in f.items(): b[sym("C_" + k):sym("C_" + k) + CF[k]] = (v & (1 << 8 * CF[k]) - 1).to_bytes(CF[k], "little")
    return b
def field(b, k): return int.from_bytes(b[sym("C_" + k):sym("C_" + k) + CF[k]], "little")
def geom(tab, b):
    """send.asm, `geom`, for slot b: TXM, TXP, TXL, TXN, TXEND, and where in the site the
    response's bytes are."""
    txm, a = MSS[field(b, "FLG") >> 2 & 3], field(b, "AS")
    o, n, h, _ = tab[a & 0x7fff]
    txl = h if a >> 15 else n
    txn = (txl + txm - 23) // (txm - 22)
    return txm, txm - 22, txl, txn, u32(22 * txn + txl + field(b, "RS")), o

def send_segs(r, checks, fail, sb, tab):   # (a run of its own: so many calls)
    """`sendseg` and `sendrun` (send.asm, `sendseg`): one segment for the sequence number asked
    for, which is the rest of the record that byte is in; or our FIN; or nothing."""
    rnd, w32 = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0])
    P_EV, E_SENT, C_KIV, C_FL2 = sym("P_EV"), sym("E_SENT"), sym("C_KIV"), sym("C_FL2")
    F_CLOSED, F_DEFER, F_FIN = sym("F_CLOSED"), sym("F_DEFER"), sym("F_FIN")
    mac = rnd(6)
    poke(r, bss("MAC"), mac)
    def seg(a, m, rs, off, snd, closed, fn="sendseg", **f):
        """Response a (| 0x8000: its head) in segments of MSS[m], from sequence number rs on;
        asked for: rs + off; C_SND = rs + snd. Returns how many bytes went."""
        flg = rnd(1)[0] & 0xf0 | m << 2 | rnd(1)[0] & F_DEFER | (F_CLOSED if closed else 0)
        b = slot(FLG=flg, AS=a, RS=rs, SND=rs + snd, FL2=rnd(1)[0] & ~F_FIN, **f)
        txm, txp, txl, txn, txend, o = geom(tab, b)
        seq, ack, off = u32(rs + off), u32(field(b, "NXT") - bool(flg & F_DEFER)), u32(off)
        sl, fr = r.data(b), frame_came(r)
        r.call("geom", s={24: sl})
        i, j, k = sends(r, fn, 0xc0, 0xc1, 0xc2, 0xc3, seq | w32() << 32, n=2, s={24: sl})
        want, ev, name = [], fr[P_EV], "%s: response %x, size %d, byte %d of %d, C_SND %d, closed %d" % (
            fn, a, m, off, u32(txend - rs), snd, closed)
        if off < u32(txend - rs):
            rec, into = divmod(off, txm)
            data = tlsrec(b[C_KIV:C_KIV + 44], field(b, "SR") + rec, sb[o + rec * txp:][:min(txp, txl - rec * txp)])[into:]
            end, flags = u32(seq + len(data)), 0x10
            if end == txend: flags = 0x19 if closed else 0x18
            want = [(fr, seq, ack, flags, data)]
        elif closed:
            end, want = txend, [(fr, txend, ack, 0x11, b"")]
        if want:
            ev |= E_SENT
            if want[0][3] & 1:                               # (our FIN takes a number too)
                b[C_FL2] |= F_FIN
                end = u32(end + 1)
            if not u32(end - field(b, "SND") - 1) >> 31: b = slot(b, SND=end)
        r.call("tnop", dump=(sl, 128), want=bytes(b), name=name + ": the slot")
        r.call("tnop", dump=(bss("FR_OFF", P_EV), 1), want=bytes([ev]), name=name + ": P_EV")
        checks.append(lambda: len(sent(r, k)) == len(want) and all(segment(mac, *f, *w) for f, w in zip(sent(r, k), want))
                      and kept(r, j, but=(19,)) or fail(name))
        return len(want[0][4]) if want else 0
    again = lambda n, into, at, end: ((into, end, 0), (n - 1, at + n, 1), (into, at + n - 1, 1), (1, at + n + 1, 1),
                                      (into, at + n + 2**31, 0), (n - 1, at, 0))
    behind = lambda end: ((end, end, 1), (end, end, 0), (end + 1, end, 1), (2**32 - 1, 0, 1), (2**32 - 1, 5, 0),
                          (end + 2**31, end + 1, 1), (end, end + 1, 1), (end, end - 1, 1))
    t = 0
    for a in list(range(len(tab))) + [1 | 0x8000, 9 | 0x8000]:
        for m in (a % 4, (a + 2) % 4):
            txm, txp, txl, txn, end, _ = geom(tab, slot(FLG=m << 2, AS=a, RS=0))
            rs = (w32(), 2**32 - 300, 2**31 - 700, 2**32 - end)[(a + m // 2) % 4]
            for rec in sorted({0, txn // 2, txn - 1} & set(range(txn))):
                n = seg(a, m, rs, rec * txm, rec * txm, (a + rec) & 1)                    # a record, when its turn comes;
                assert n == min(txm, end - rec * txm) > 22
                for x in range(3):                                                        # again, from where the client lacks it
                    t += 1
                    into, snd, closed = again(n, 1 + w32() % (n - 1), rec * txm, end)[t % 6]
                    seg(a, m, rs, rec * txm + into, snd, closed)
            for x in range(4):                                                            # behind it: our FIN, or nothing
                t += 1
                off, snd, closed = behind(end)[t % 8]
                seg(a, m, rs, off, snd, closed, fn=("sendseg", "sendrun")[t & 1])
    for m in range(4):                                       # (`sendrun`: the same, from C_SND on; record numbers go round)
        txm, _, _, txn, end, _ = geom(tab, slot(FLG=m << 2, AS=9, RS=0))
        for rec in range(txn): seg(9, m, w32(), rec * txm, rec * txm, rec & 1, fn="sendrun", SR=2**32 - 2)

def test_send():
    """send.s: `sm`, `ackno` and `geom` against what send.asm computes; `sendseg`'s segments:
    the record AESGCM makes of the site's bytes, from the byte asked for; what moves on."""
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1
        if bad <= 8: print("FAIL send: " + what)
    rnd, w32, can = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0]), [0xc0c0 + k for k in range(7)]
    P_PORTS, P_EV, E_SENT, C_KIV = sym("P_PORTS"), sym("P_EV"), sym("E_SENT"), sym("C_KIV")
    F_CLOSED, F_DEFER, F_FIN = sym("F_CLOSED"), sym("F_DEFER"), sym("F_FIN")
    # sm: a TLS connection, past the handshake, whose client's ack is not before the response
    for port in (0, 1, 0x80):
        for st in (0, 1, w32() | 2):
            for d in (0, 1, 2**31 - 1, 2**31, 2**31 + 1, 2**32 - 1, w32()):
                rs = w32()
                poke(r, bss("FR_OFF", P_PORTS + 2), bytes([port]))
                i, j = regs(r, "sm", *can, s={24: r.data(slot(ST=st, RS=rs, ACK=rs + d))})
                checks.append(lambda i=i, j=j, want=bool(port and st and not d >> 31), t=(port, st, d): (
                    bool(r.res[i][1] & C_) == want and [reg(r, j)[x] for x in range(7)] == can and kept(r, j)
                    or fail("sm: port's byte %x, C_ST %x, ack - start %x" % t)))
    # ackno: all the client sent, or all but the last byte
    for nxt in (0, 1, 2**32 - 1, w32(), w32()):
        for flg in (0, F_DEFER, 0xff & ~F_DEFER, 0xff, rnd(1)[0], rnd(1)[0]):
            i, j = regs(r, "ackno", *can, s={24: r.data(slot(NXT=nxt, FLG=flg))})
            checks.append(lambda j=j, want=u32(nxt - bool(flg & F_DEFER)), t=(nxt, flg): (
                reg(r, j)[0] == want and [reg(r, j)[x] for x in range(1, 7)] == can[1:] and kept(r, j)
                or fail("ackno: C_NXT %x, C_FLG %x" % t)))
    # geom: every response of the site, whole and its head, in segments of every size
    sb, tab = site()
    SITE, AT = ro("SITE"), sym("AT_OFF")
    assert len(tab) == sym("A_400") + 1 and sb[tab[sym("A_404")][0]:].startswith(b"HTTP/1.1 404 ")
    r.call("tnop", dump=(SITE, 4096), want=sb[:4096], name="the site, where x27 says")
    for a in range(len(tab)):
        for head in (0, 0x8000):
            for m in range(4):
                b = slot(FLG=rnd(1)[0] & 0xf3 | m << 2, AS=a | head)
                g = geom(tab, b)
                i, j = regs(r, "tgeom", 0xc12c12, s={24: r.data(b)}, dump=(bss("TXM"), 20), want=struct.pack("<5I", *g[:5]),
                            name="geom: response %d, head %x, size %d" % (a, head, m))
                r.call("tnop", dump=(bss("TXBLOB"), 8), want=struct.pack("<Q", SITE + g[5]), name="geom: TXBLOB of %d" % a)
                checks.append(lambda j=j, g=g, a=a: [reg(r, j)[x] for x in range(4)] == [SITE + AT, g[3], g[4], 0xc12c12] and kept(r, j)
                              or fail("geom: response %d: what it leaves in x9, x8, x13, or x12" % a))
    bad += r.run()
    for c in checks: c()
    r, checks = Run(), []
    send_segs(r, checks, fail, sb, tab)
    bad += r.run()
    for c in checks: c()
    return bad

# request.asm, as Python: what `seek`, `pick` and `record` must do
H_HOST, H_AE, H_INM = b"*host:", b"*accept-encoding:", b"*if-none-match:"
def seek_m(pat, hay, stop):
    """Where in hay the bytes behind pat begin, if pat is in it before a byte `stop` (hay's
    bytes with their bit 5 set); None if not."""
    for at in range(len(hay) - len(pat) + 1):
        if bytes(c | 0x20 for c in hay[at:at + len(pat)]) == pat: return at + len(pat)
        if hay[at] == stop: return None
def pick_m(sb, tab, a, hdr, behind=b""):
    """The form of response a for a request with these header lines (and what lies behind them
    in memory: four bytes of it may be looked at)."""
    def tok(line, t):
        at = seek_m(t, line, 10)
        return at is not None and (line + behind)[at:at + 4] != b";q=0"
    fl = tab[a][3]
    at = seek_m(H_AE, hdr, 0) if fl & 6 else None
    if at is not None:
        if fl & 4 and tok(hdr[at:], b"br"): a += 4
        elif tok(hdr[at:], b"gzip"): a += 2
    at = seek_m(H_INM, hdr, 0) if fl & 8 else None
    if at is not None:
        o = tab[a + 1][0] + sym("ETAG_AT")
        if seek_m(sb[o:o + sym("ETAG_LEN")], hdr[at:], 10) is not None: a += 1
    return a
def fnv(b):
    h = 0x811c9dc5
    for c in b: h = u32((h ^ c) * 0x01000193)
    return h
def request_m(sb, tab, said, behind):
    """The response (as C_AS has it) for what a record says, or None if that is no request."""
    head, q = 0, said
    if said[:5] == b"HEAD ": head, q = 0x8000, said[1:]
    elif said[:4] != b"GET ":
        for i, c in enumerate(said + b"\x17"):
            if c == 58 or c < 32 or c == 32 and i == 0: return None
            if c == 32: return sym("A_405")
    if seek_m(H_HOST, q, 0) is None: return head | sym("A_400")
    path = q[4:]
    path = path[:next((i for i, c in enumerate(path) if c <= 32 or c == 63), len(path))]
    h = i = fnv(path)
    while True:                          # (tools/pack.py: the table of paths)
        hash_, o = struct.unpack_from("<II", sb, 8 * (i & sym("PT_MASK")))
        if o == 0: return head | sym("A_404")
        a, n = struct.unpack_from("<HH", sb, o)
        if hash_ == h and sb[o + 4:o + 4 + n] == path: return head | pick_m(sb, tab, a, q[4 + n:], behind)
        i += 1
def record_m(sb, tab, b, rec):
    """`record` for slot b (which changes as the slot must) and the record rec. Returns
    whether it says "not yet"."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.exceptions import InvalidTag
    kiv, st = bytes(b[sym("C_KIV") + 44:sym("C_KIV") + 88]), field(b, "ST")
    if len(rec) < 22 or rec[0] != 23: return False
    nonce = kiv[32:40] + bytes(x ^ y for x, y in zip(kiv[40:44], struct.pack(">I", u32(st - 1))))
    try: said = AESGCM(kiv[:16]).decrypt(nonce, bytes(rec[5:]), b"\x17\x03\x03" + struct.pack(">H", len(rec) - 5))
    except InvalidTag: return False
    n = len(said.rstrip(b"\0")) - 1      # (where the byte is that says what it holds)
    last, a = n < 0, None
    if n >= 0 and said[n] == 23: a = request_m(sb, tab, said[:n], said[n:] + rec[-16:])
    if a is not None:
        _, _, _, txn, txend, _ = geom(tab, b)
        if txend != field(b, "ACK"): return True
        b[:] = slot(b, SR=field(b, "SR") + txn, AS=a, RS=field(b, "SND"), FLG=field(b, "FLG") & ~sym("F_DUP3"),
                    CW=min(max(field(b, "CW"), sym("WIN")), 44))
        last = tab[a & 0x7fff][3] & 1 or field(b, "SR") >> sym("KEYLIFE")
    if last or st >= 2**32 - 2: b[:] = slot(b, FLG=field(b, "FLG") | sym("F_CLOSED"))
    b[:] = slot(b, ST=st + 1)
    return False

def request_records(sb, tab, js):
    """`record`: what a client's record does to its connection's slot (`record_m`), which
    response a request picks (site.json), and what is refused: the slot stays as it was."""
    import random
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1
        if bad <= 8: print("FAIL request: " + what)
    rnd, w32, C_KIV, F_CLOSED = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0]), sym("C_KIV"), sym("F_CLOSED")
    A_404, A_405, A_400 = sym("A_404"), sym("A_405"), sym("A_400")
    mac = rnd(6)
    poke(r, bss("MAC"), mac)
    def ready(old=0, **f):
        """A slot whose client has all of the response before (`old`), and is not closed."""
        b = slot(AS=old, **{"FLG": rnd(1)[0] & ~F_CLOSED, "ST": 1 + w32() % 1000, "SR": w32() % 1000, **f})
        return slot(b, ACK=geom(tab, b)[4])
    def sealed(b, said, typ=23, pad=0, key=44, st=None):
        """The record a client makes of `said` for the slot b (key=0: under our key, not its)."""
        st = field(b, "ST") if st is None else st
        kiv = b[C_KIV + key:C_KIV + key + 44]
        return tlsrec(kiv, st - 1, said + bytes([typ]) + bytes(pad - 1), 0) if pad else tlsrec(kiv, st - 1, said, typ)
    def go(b, rec, name, n=None):
        """`record` for slot b and the record rec (n: the length said, if not its own). Returns
        the slot as it must be afterwards, where it is, and whether `record` must say "not yet"."""
        b, n = bytearray(b), len(rec) if n is None else n
        sl, at = r.data(b), r.data(rnd(8) + rec + rnd(24)) + 8
        i, j = regs(r, "record", 0xc0c0, at, 0xc2c2, n, s={24: sl})
        cs = record_m(sb, tab, b, rec[:n])
        r.call("tnop", dump=(sl, 128), want=bytes(b), name="record: " + name + ": the slot")
        checks.append(lambda: bool(r.res[i][1] & C_) == cs and reg(r, j)[3] == n
                      and kept(r, j) or fail("record: " + name))
        return b, sl, cs
    def ask(said, old=0, name=None, **f):
        """A request as a record, to a slot that is ready for it: the slot afterwards."""
        b = ready(old, **f)
        after, sl, cs = go(b, sealed(b, said), name or repr(said[:60]))
        assert not cs and field(after, "ST") == u32(field(b, "ST") + 1) and field(after, "RS") == field(b, "SND")
        return after
    is_ = lambda a, text: sb[tab[a][0]:tab[a][0] + tab[a][2]] == text.encode()
    closed = lambda b: bool(field(b, "FLG") & F_CLOSED)
    host = b" HTTP/1.1\r\nHost: k15\r\n"
    # every path of the site, GET and HEAD, as it is and compressed, new and not modified
    for path, e in js["paths"].items():
        f = e.get("forms", {})
        for m, head in ((b"GET ", 0), (b"HEAD ", 0x8000)):
            for q in (b"", b"?", b"?x=1&y=/index.html"):
                b = ask(m + path.encode() + q + host + b"\r\n")
                assert field(b, "AS") >> 15 == head >> 15 and is_(field(b, "AS") & 0x7fff, e["head"]) and not closed(b), path
            for enc in f:
                l = b"" if enc == "plain" else b"Accept-Encoding: " + enc.encode() + b"\r\n"
                b = ask(m + path.encode() + host + l + b"User-Agent: x\r\n\r\n")
                assert field(b, "AS") == head | next(i for i in range(len(tab)) if is_(i, f[enc]["head"])), (path, enc)
                b = ask(m + path.encode() + host + l + b"If-None-Match: " + f[enc]["etag"].encode() + b"\r\n\r\n")
                assert field(b, "AS") == head | next(i for i in range(len(tab)) if is_(i, f[enc]["not_modified"])), (path, enc)
    # what the site has not; what is no request of ours; what is no request at all
    for said, a in [(b"GET /nope" + host, A_404), (b"GET /index.htm" + host, A_404), (b"GET /index.html/" + host, A_404),
                    (b"GET /INDEX.HTML" + host, A_404), (b"GET " + host, A_404), (b"GET /a/b" + host, A_404),
                    (b"GET /" + b"a" * 1200 + host, A_404), (b"HEAD /nope" + host, A_404 | 0x8000), (b"GET /mid.txt\x01" + host, None),
                    (b"GET / HTTP/1.1\r\n\r\n", A_400), (b"HEAD / HTTP/1.1\r\nX-Host: k15\r\n\r\n", A_400 | 0x8000),
                    (b"GET /nope HTTP/1.1\r\nHos", A_400), (b"GET /small.txt\nhOST:", None), (b"GET /*host:", A_404),
                    (b"POST /" + host, A_405), (b"OPTIONS * HTTP/1.1\r\n", A_405), (b"get /" + host, A_405), (b"HEAD/ " + host, A_405),
                    (b"GET\t/" + host, -1), (b" GET /" + host, -1), (b"Host: k15\r\n", -1), (b"abc", -1), (b"", -1), (b"GET", -1),
                    (b"HEAD", -1), (b"G:T /" + host, -1), (b"\x00GET /" + host, -1), (b"x \x00", A_405)]:
        b = ready()
        after, _, cs = go(b, sealed(b, said), repr(said[:40]))
        if a == -1: assert after == slot(b, ST=field(b, "ST") + 1), said     # (it counts, and that is all)
        elif a is not None: assert field(after, "AS") == a and closed(after) == (a & 0x7fff != A_404), said
        else: assert is_(field(after, "AS"), js["paths"]["/mid.txt" if b"mid" in said else "/small.txt"]["head"]), said
    # a path that is the beginning of one of the site's, or goes on behind it, and is looked for in its place
    slots, mask, n = [struct.unpack_from("<II", sb, 8 * i) for i in range(sym("PT_MASK") + 1)], sym("PT_MASK"), 0
    def places(path):
        i, out = fnv(path), []
        while slots[i & mask][1]: out, i = out + [i & mask], i + 1
        return out
    for i, (_, o) in enumerate(slots):
        if not o: continue
        at = o + 4 + struct.unpack_from("<H", sb, o + 2)[0]
        for path in [sb[o + 4:k] for k in range(o + 4, at)] + [sb[o + 4:at] + x for x in (b"x", b"/", sb[at:at + 8].split(b" ")[0])]:
            if i in places(path) and path.decode("latin1") not in js["paths"] and all(c > 32 and c != 63 for c in path):
                n += 1
                assert field(ask(b"GET " + path + host + b"\r\n"), "AS") == A_404, path
    assert n >= 2                                            # (test/www has such)
    request_more(r, sb, tab, js, ready, sealed, go, ask, mac)
    bad += r.run()
    for c in checks: c()
    return bad

def request_more(r, sb, tab, js, ready, sealed, go, ask, mac):
    """More of `request_records`: what counts and is no request; what is refused; when a
    request must wait; when the connection closes; and what the client then gets."""
    import random
    rnd, w32, C_KIV, F_CLOSED, F_DUP3 = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0]), sym("C_KIV"), sym("F_CLOSED"), sym("F_DUP3")
    get = b"GET /mid.txt HTTP/1.1\r\nHost: k15\r\n\r\n"
    mid = next(i for i in range(len(tab)) if sb[tab[i][0]:].startswith(js["paths"]["/mid.txt"]["head"].encode()))
    closed = lambda b: bool(field(b, "FLG") & F_CLOSED)
    for typ, said, pad in ((21, b"\x01\x00", 0), (22, b"\x18\x00\x00\x01\x00", 0), (21, b"\x02\x28", 9), (20, b"\x01", 0), (0, b"", 0),
                           (0, bytes(40), 0), (24, get, 0), (22, get, 3)):
        b = ready()                                          # an alert, a KeyUpdate, ...: they count; zeros: we close
        after, _, cs = go(b, sealed(b, said, typ, pad), "what holds a %d" % typ)
        assert not cs and after == slot(b, ST=field(b, "ST") + 1, FLG=field(b, "FLG") | (0 if typ else F_CLOSED))
    for pad in (1, 2, 15, 16, 17, 300):                      # a request with zeros behind it (RFC 8446, 5.4)
        b = ready()
        after, _, _ = go(b, sealed(b, get, pad=pad), "a request and %d zeros" % pad)
        assert field(after, "AS") == mid and not closed(after)
    b = ready()
    good = sealed(b, get)
    flip = lambda rec, at, bit=1: rec[:at] + bytes([rec[at] ^ bit]) + rec[at + 1:]
    bads = [(flip(good, 0, x), "its first byte ^ %x" % x) for x in (1, 2, 3, 0x80, 0xff)]           # not what it must begin with,
    bads += [(flip(good, at, 1 << at % 8), "byte %d" % at) for at in list(range(5, 12)) + list(range(len(good) - 17, len(good)))]
    bads += [(sealed(b, get, st=field(b, "ST") + x), "number + %d" % x) for x in (1, -1, 2**31)]    # not its next one,
    bads += [(sealed(b, get, key=0), "our key"), (good + b"\0", "a byte more"), (good[:5] + good[6:], "a byte less")]
    for rec, name in bads:                                   # not the client's: nothing changes
        after, _, cs = go(b, rec, "a record that is not the client's: " + name)
        assert not cs and after == b, name
    for n in (0, 1, 5, 20, 21, len(good) - 1, len(good) - 16):       # (nor when less of it is said to be there)
        after, _, cs = go(b, good, "a record of which %d bytes came" % n, n=n)
        assert not cs and after == b
    after, _, _ = go(b, flip(flip(good, 1, 0xff), 3, 0x55), "a record whose header says otherwise")   # (the header's other bytes are `tcp`'s)
    assert field(after, "AS") == mid
    for old in (0, mid, 1, 1 | 0x8000):                      # the response before is not all acknowledged: not yet
        for d in (1, -1, 2**31, -22):
            b = ready(old)
            b = slot(b, ACK=field(b, "ACK") + d)
            for said in (get, b"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n", b"GET / HTTP/1.1\r\n\r\n", b"PUT / HTTP/1.1\r\n\r\n"):
                after, _, cs = go(b, sealed(b, said), "a request while response %x is on its way (ack + %d)" % (old, d))
                assert cs and after == b
            after, _, cs = go(b, sealed(b, b"\x01\x00", 21), "an alert while response %x is on its way" % old)
            assert not cs and field(after, "ST") == field(b, "ST") + 1
    for old in (0, mid, 1, 9, 1 | 0x8000):                   # the response before: its records are counted, the new one starts
        for m in range(4):                                   # where we are; and no key seals more than 2^KEYLIFE and a response
            txn = geom(tab, slot(FLG=m << 2, AS=old))[3]
            for sr, shut in ((0, 0), (2**sym("KEYLIFE") - txn - 1, 0), (2**sym("KEYLIFE") - txn, 1), (2**sym("KEYLIFE") + 7, 1),
                             (2**32 - 1 - txn, 1), (2**32 - txn, 0)):
                after = ask(get, old, "response %x before, %d records of our key" % (old, sr), SR=sr, FLG=rnd(1)[0] & 0xf2 | m << 2)
                assert field(after, "SR") == u32(sr + txn) and closed(after) == bool(shut) and field(after, "AS") == mid
    for st, shut in ((1, 0), (2, 0), (2**31, 0), (2**32 - 3, 0), (2**32 - 2, 1), (2**32 - 1, 1)):    # (C_ST is never 0 here)
        assert closed(ask(get, name="the client's record %d" % st, ST=st)) == bool(shut)
        b = ready(ST=st)
        assert closed(go(b, sealed(b, b"\x01\x00", 21), "the client's alert, record %d" % st)[0]) == bool(shut)
    for cw in (0, 1, 9, 10, 11, 43, 44, 45, 200, 255):       # how much may be on its way at first; and no loss is being made good
        for flg in (0, 0x20, 0x40, 0x60, 0xfe):
            after = ask(get, name="C_CW %d, C_FLG %x" % (cw, flg), CW=cw, FLG=flg)
            assert field(after, "CW") == min(max(cw, sym("WIN")), 44) and field(after, "FLG") == flg & ~F_DUP3
    for said, text in ((b"GET / HTTP/1.1\r\nHost: k15\r\nAccept-Encoding: gzip, br\r\n\r\n", js["paths"]["/"]["forms"]["br"]["head"]),
                       (b"GET /small.txt HTTP/1.1\r\nHost: k15\r\n\r\n", js["paths"]["/small.txt"]["head"]),
                       (b"HEAD /rand.bin HTTP/1.1\r\nHost: k15\r\n\r\n", js["paths"]["/rand.bin"]["head"]),
                       (b"GET /nope HTTP/1.1\r\nHost: k15\r\n\r\n", js["not_found"]["head"])):
        b = ready(mid)                                       # and what the client then gets: the site's bytes, under our key
        after, sl, _ = go(b, sealed(b, said), "a request, and its answer")
        frame_came(r)
        r.call("geom", s={24: sl})
        sends(r, "sendseg", 0, 0, 0, 0, field(after, "RS"), n=2, s={24: sl})
        txm, txp, txl, txn, txend, o = geom(tab, after)
        assert sb[o:o + txl].startswith(text.encode()) and (txl == len(text)) == (said[:4] == b"HEAD")
        r.call("tnop", dump=(r.fa + 8 + 54, min(txp, txl) + 22), name="the first record of the answer to %r" % said[:20],
               want=tlsrec(after[C_KIV:C_KIV + 44], field(after, "SR"), sb[o:o + min(txp, txl)]))

def test_request():
    """request.s: `seek` and `pick` against request.asm's ways (as Python, above), and `pick`
    against what tools/pack.py says the site holds (site.json); `record`: requests sealed as a
    client seals them, and what must be refused."""
    import json, random
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1
        if bad <= 8: print("FAIL request: " + what)
    rnd, w32 = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0])
    sb, tab = site()
    js = json.load(open(build + "/site.json"))
    # seek: a pattern with a count before it, or `seekn`: a bare one
    def seek(pat, hay, stop, behind=b"", bare=False):
        a = r.data(rnd(8) + hay + behind + rnd(8)) + 8
        p = r.data((b"" if bare else bytes([len(pat)])) + pat + rnd(4))
        i, j = regs(r, "tseekn" if bare else "seek", p, 0xc1, a + len(hay), len(pat) if bare else 0xc3, stop, a)
        want = seek_m(pat, hay, stop)
        checks.append(lambda: bool(r.res[i][1] & Z_) == (want is not None) and (want is None or reg(r, j)[5] == a + want)
                      and [reg(r, j)[x] for x in (1, 2, 3, 4)] == [0xc1, a + len(hay), len(pat) if bare else 0xc3, stop] and kept(r, j)
                      or fail("seek: %r in %r before a byte %d" % (pat, hay, stop)))
        return want
    get = b"GET / HTTP/1.1\r\n"
    assert seek(H_HOST, get + b"Host: x\r\n\r\n", 0) == len(get) + 5 == seek(H_HOST, get + b"HOST: x\r\n\r\n", 0)
    assert seek(H_HOST, get + b"hoSt:", 0) == len(get) + 5 and seek(H_HOST, get + b"Host", 0, behind=b":") is None
    assert seek(H_HOST, get + b"X-Host: x\r\nHost : x\r\n\r\n", 0) is None and seek(H_HOST, b"\nHost:", 0) == 6
    assert seek(H_HOST, b"", 0) is None and seek(H_HOST, b"Host:", 0) is None and seek(H_HOST, b"*host:", 0) == 6
    assert seek(b"br", b" gzip, br\r\n", 10) == 9 and seek(b"br", b" gzip\r\nX: br\r\n", 10) is None
    assert seek(b"br", b" gzip\r\n", 10, behind=b"br") is None and seek(b"gzip", b" GZip\r\n", 10) == 5
    assert seek(b"ab", b"x\0ab", 0) is None and seek(b"ab", b"x\0ab", 10) == 4 and seek(b"*x", b"ab\nx", 10) == 4
    assert seek(b'"0123456789abcdef"', b' W/"0123456789abcdef"\r\n', 10, bare=True) == 21
    assert seek(b'"0123456789abcdef"', b' "0123456789abcdee", "0123456789abcde', 10, behind=b'f"', bare=True) is None
    for t in range(300):
        pat = bytes(random.choice(b"ab*:q") for _ in range(random.randint(1, 4)))
        hay = bytes(random.choice(b"aAbB*\n: q\0") for _ in range(random.randint(0, 24)))
        seek(pat, hay, random.choice((0, 10, 32, 97)), behind=bytes(random.choice(b"ab*:q") for _ in range(4)), bare=t & 1)
    for n in range(48):                                          # (just where they can still begin, and just not)
        assert seek(b"ab", b"x" * n + b"Ab", 10) == n + 2 and seek(b"ab", b"x" * n + b"a", 10, behind=b"b") is None
    for t in range(200):                                         # (longer: across the 16 that `seek` looks at at once)
        pat = bytes(random.choice(b"ab*:q") for _ in range(random.randint(1, 20)))
        hay = bytes(random.choice(b"xyzab" if t & 2 else b"aAbB*\n: q\0") for _ in range(random.randint(0, 80)))
        seek(pat, hay, random.choice((0, 10, 32, 97)), behind=pat[:random.randint(0, len(pat))] + bytes(16), bare=t & 1)
    # pick: the form of a response that a request's header lines ask for
    def pick(a, hdr, behind=b"\x17" + bytes(20), fake=None):
        at = r.data(rnd(8) + hdr + behind + rnd(8)) + 8
        i, j = regs(r, "tpick", a, at, at + len(hdr), fake[0] if fake else 0)
        want = pick_m(*(fake[1:] if fake else (sb, tab)), a, hdr, behind)
        checks.append(lambda: [reg(r, j)[x] for x in range(3)] == [want, at, at + len(hdr)] and kept(r, j)
                      or fail("pick: response %d, lines %r: %d, not %d" % (a, hdr, reg(r, j)[0], want)))
        return want
    is_ = lambda a, text: sb[tab[a][0]:tab[a][0] + tab[a][2]] == text.encode()      # (response a has this head?)
    lines = lambda *l: b" HTTP/1.1\r\nHost: k15\r\n" + b"".join(x.encode() + b"\r\n" for x in l) + b"\r\n"
    for path, e in js["paths"].items():
        a = next(i for i in range(len(tab)) if is_(i, e["head"]))
        f = e.get("forms", {})
        assert (tab[a][3] & 14) == (2 if "gzip" in f else 0) | (4 if "br" in f else 0) | (8 if f else 0), path
        assert is_(pick(a, lines()), e["head"]) and is_(pick(a, lines("User-Agent: x", "Accept: */*")), e["head"])
        ae = {"gzip": ("gzip",), "br": ("br",), "gzip, deflate, br": ("br", "gzip"), "GZIP": ("gzip",), "identity": (), "": (),
              "br;q=0, gzip": ("gzip",), "gzip;q=0": (), "br;q=0.5": (), "deflate,gzip;q=1.0, br;q=0": ("gzip",), "x-gzip, BR;Q=1": ("br", "gzip")}
        for said, takes in ae.items():
            form = next((x for x in takes if x in f), "plain")
            for name in ("Accept-Encoding", "accept-encoding", "ACCEPT-ENCODING"):
                got = pick(a, lines("Accept: text/html", name + ": " + said, "Accept-Language: br"))
                assert is_(got, f[form]["head"] if f else e["head"]), (path, said)
            assert is_(pick(a, lines("X-Accept-Encoding: " + said, "X: y\rAccept-Encoding: " + said)), e["head"])
            if not f: continue
            for inm, same in ((f[form]["etag"], 1), ("W/" + f[form]["etag"], 1), ('"x", ' + f[form]["etag"], 1), ('"0123456789abcdef"', 0),
                              (f[form]["etag"][:-2] + '"', 0), (f[form]["etag"].upper(), 1), ("*", 0), ("\r\n " + f[form]["etag"], 0),
                              (f[form]["etag"][:-1] + "x", 0), ("x" + f[form]["etag"][1:], 0)):
                for l in (("Accept-Encoding: " + said, "If-None-Match: " + inm), ("if-none-match: " + inm, "Accept-Encoding: " + said)):
                    assert is_(pick(a, lines(*l)), f[form]["not_modified" if same else "head"]), (path, l)
            other = next((x for x in f if x != form), None)             # (another form's ETag: not what it would get)
            if other: assert is_(pick(a, lines("Accept-Encoding: " + said, "If-None-Match: " + f[other]["etag"])), f[form]["head"])
    bits = ["Accept-Encoding:", "accept-encoding: ", "If-None-Match:", "if-none-match: ", "br", "gzip", ";q=0", ";q=1", ", ", "\r\n", "\n",
            "\r\n", " ", "x", '"32ee9c7b2eff914d"', '"87b77c350dba02bd"', "\0", "*"] + [e["forms"][x]["etag"] for e in js["paths"].values()
                                                                                     for x in e.get("forms", {})]
    def faked(flags):                    # the site, if these were the flags of its responses
        b = bytearray(sb)
        for a, fl in enumerate(flags): struct.pack_into("<I", b, sym("AT_OFF") + 16 * a + 12, fl)
        return r.data(b), bytes(b), [e[:3] + (fl,) for e, fl in zip(tab, flags)]
    fl, et = [e[3] for e in tab], [e["forms"][x]["etag"] for e in js["paths"].values() for x in e.get("forms", {})]
    for a in (1, 7, 11):                 # (pack.py makes no file here with gzip and no brotli, ...: as if it had)
        for x in (0, 2, 4, 6, 8, 10, 12, 14):
            fake = faked(fl[:a] + [x] + fl[a + 1:])
            for said in ("gzip", "br", "br, gzip", "br;q=0, gzip", "identity"):
                pick(a, lines("Accept-Encoding: " + said), fake=fake)
                for e in et[:3]: pick(a, lines("If-None-Match: " + e, "Accept-Encoding: " + said), fake=fake)
    fakes = [faked([random.randrange(16) for _ in tab]) for _ in range(8)]
    for t in range(1000):
        hdr = "".join(random.choice(bits) for _ in range(random.randint(0, 12))).encode()
        pick(random.randrange(len(tab) - 5), hdr, behind=random.choice((b";q=0", b"\x17" + rnd(3), b"=0\r\n")),
             fake=random.choice(fakes) if t & 1 else None)
    bad += r.run()
    for c in checks: c()
    return bad + request_records(sb, tab, js)

# ---- conn.s and timer.s ----------------------------------------------------------------
def _gmul(a, b):                         # in GF(2^8)
    p = 0
    for _ in range(8):
        p ^= a * (b & 1)
        a, b = (a << 1) ^ (0x11b if a & 0x80 else 0), b >> 1
    return p
_rol = lambda x, n: (x << n | x >> 8 - n) & 255
_INV = [0] + [next(b for b in range(1, 256) if _gmul(a, b) == 1) for a in range(1, 256)]
_S = bytes(q ^ _rol(q, 1) ^ _rol(q, 2) ^ _rol(q, 3) ^ _rol(q, 4) ^ 0x63 for q in _INV)

def aes_rk(rk, b):
    """FIPS-197, 5.1, with eleven round keys as they come (`aesr`): what `prf` is made of."""
    x = lambda a, k: bytes(p ^ q for p, q in zip(a, k))
    b = x(b, rk[:16])
    for n in range(1, 11):
        b = bytes(_S[b[5 * i % 16]] for i in range(16))
        if n < 10:
            b = bytes(_gmul(c[i], 2) ^ _gmul(c[(i + 1) % 4], 3) ^ c[(i + 2) % 4] ^ c[(i + 3) % 4]
                      for c in (b[j:j + 4] for j in range(0, 16, 4)) for i in range(4))
        b = x(b, rk[16 * n:16 * n + 16])
    return b

def prf_model(hks, fr):
    """conn.s's `prf`: of the frame's addresses and ports, behind four bytes of zero."""
    return aes_rk(hks, bytes(4) + fr[26:38])

def tcp_frame(ip, port, dport=443, seq=0, ack=0, n=64, fl=0x10, win=0x1000, our=bytes([10, 0, 2, 15])):
    """A frame as `tcp` has it in FR when it calls `find`: P_SEQ and P_ACK in host order."""
    f = bytearray(os.urandom(n))
    f[12:14] = b"\x08\x00"
    f[14] = 0x45
    f[23] = 6
    f[26:30], f[30:34] = ip, our
    f[34:38] = struct.pack(">HH", port, dport)
    f[38:46] = struct.pack("<II", seq, ack)
    f[46], f[47] = 0x50, fl
    f[48:50] = struct.pack(">H", win)
    return bytes(f)

def table_env(lo=0x44000000, mib=2):
    """One QEMU: `tables` over a space of its own; what it left in the variables (a dict of
    the qwords and dwords by name)."""
    r = Run()
    i = r.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym("tables"), s={20: lo, 21: lo + (mib << 20)}, dump=(BSS, 0xe0))
    if r.run(): sys.exit("tables")
    got, v = r.res[i][2], {}
    v["bss"] = got
    for n in ("TT", "PT", "TMF", "TMT", "TQB", "HSP", "OOBASE", "CNTDIV"):
        v[n] = struct.unpack_from("<Q", got, sym(n))[0]
    v["TT+8"], v["PT+8"] = (struct.unpack_from("<Q", got, sym(n) + 8)[0] for n in ("TT", "PT"))
    for n in ("TMMASK", "HSMASK"): v[n] = struct.unpack_from("<I", got, sym(n))[0]
    return v

def table_setup(r, lo=0x44000000, mib=2):
    """The same in the run `r`, before its other calls."""
    r.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym("tables"), s={20: lo, 21: lo + (mib << 20)})

class Conns:
    """The two tables as `find` is to see them: what conn.asm's `find` does, and of what it
    leaves open the choice of conn.s: a new connection gets the last free slot of the bucket
    with more of them; a bucket is picked by one of the hash's first two words with the
    other below it, as a fraction (conn.asm: by the word alone; that is now and then one less)."""
    def __init__(self, env, hks, nbt, nbp):
        self.hks, self.mem, self.now, self.idle = hks, {}, 0, sym("IDLE")
        self.tab = {True: (env["TT"], nbt, sym("TSLOT")), False: (env["PT"], nbp, sym("PSLOT"))}
    def q(self, a): return bytes(self.mem.get(a, bytes(8)))
    def buckets(self, fr):
        h = prf_model(self.hks, fr)
        h0, h1 = struct.unpack("<II", h[:8])
        base, nb, size = self.tab[fr[36] != 0]
        first = base + ((h0 << 32 | h1) * nb >> 64) * 16 * size
        second = base + ((h1 << 32 | h0) * nb >> 64) * 16 * size
        return h, [[b + i * size for i in range(16)] for b in (first, second)]
    def find(self, fr):
        """(the hash, found, the slot, what CLAIMQ must say or None)"""
        h, bk = self.buckets(fr)
        for b in bk:
            for a in b:
                if self.q(a)[:6] == fr[26:30] + fr[34:36]: return h, True, a, None
        free = [[a for a in b if self.q(a)[:4] == bytes(4)] for b in bk]
        if free[0] or free[1]:
            a = (free[1] if len(free[1]) > len(free[0]) else free[0])[-1]
            return h, False, a, self.q(a)
        best, slot = self.idle, 0
        for b in bk:
            for a in b:
                age = (self.now - self.q(a)[7]) & 255
                if age > best and age != 255: best, slot = age, a
        return h, False, slot, self.q(slot) if slot else None

ZF, CFL = 4, 2                            # the flags as `Run.res` has them (N = 8, V = 1)

def looked(r, look):
    """After a run: each (call, qwords it must have left (None: whatever), flags, which flags,
    name) of `look` against what the call left. Returns how many did not."""
    bad = 0
    for i, want, fl, mask, name in look:
        got = list(struct.unpack("<%dQ" % (len(r.res[i][2]) // 8), r.res[i][2]))
        if any(w is not None and g != w for g, w in zip(got, want)) or r.res[i][1] & mask != fl:
            bad += 1
            if bad < 6: print("FAIL %s: %s flags %x, want %s flags %x" % (name, [hex(g) for g in got], r.res[i][1],
                                                                        [w if w is None else hex(w) for w in want], fl))
    return bad

def conn_walk(r, env, hks, look):
    """`find`, `hold`, `own` for packets of clients new and known, while slots fill, fall
    quiet and are given up: two buckets for TLS, one for port 80 (calls into r; what they
    must leave goes to `look`: call, x0-x4 and x24 (None: whatever), flags, which flags)."""
    nbt, nbp, FR, keep = 2, 1, bss("FR_OFF"), r.space(48)
    poke(r, bss("TT", 8), struct.pack("<Q", nbt))
    poke(r, bss("PT", 8), struct.pack("<Q", nbp))
    m, live = Conns(env, hks, nbt, nbp), {}
    rnd = lambda n: int.from_bytes(os.urandom(n), "little")
    client = lambda port=None: tcp_frame(os.urandom(3) + b"\x01", rnd(2), port or (443, 80)[rnd(1) < 100])
    def found(fr, name):
        poke(r, FR, fr)
        (h, hit, slot, claim), x = m.find(fr), [rnd(8) for _ in range(4)]
        look.append((r.call("tcon", *x, rnd(8), 0, keep, sym("find"), s={24: rnd(8)}, dump=(keep, 48)),
                     x + [None, slot], 0 if hit else CFL | ZF if slot == 0 else CFL, CFL if hit else CFL | ZF, name))
        r.call("tnop", dump=(bss("HKO"), 16), want=h, name=name + ": HKO")
        if claim is not None: r.call("tnop", dump=(bss("CLAIMQ"), 8), want=claim, name=name + ": CLAIMQ")
        return hit, slot
    def held(slot, fr, mine, name):      # `hold` or `own` of a slot for the frame fr
        poke(r, FR, fr)
        which, x, old = ("hold", "own")[rnd(1) < 60], [rnd(8) for _ in range(5)], m.q(slot)
        if which == "hold": m.mem[slot] = old[:7] + bytes([m.now])
        look.append((r.call("tcon", *x, 0, keep, sym(which), s={24: slot}, dump=(keep, 48)),
                     x[:4] + [old[7] if which == "hold" else x[4], slot], ZF if mine else 0, ZF | CFL, name + " " + which))
        r.call("tnop", dump=(slot, 8), want=m.q(slot), name=name + ": the slot after " + which)
    def make(slot, fr):                  # as `tcp` makes a connection: address, port, flags, C_AGE
        m.mem[slot] = fr[26:30] + fr[34:36] + bytes([rnd(1), m.now])
        poke(r, slot, m.mem[slot])
        live[slot] = fr
    def clock(now):
        m.now = now & 255
        poke(r, bss("NOW"), bytes([m.now]))
    for step in range(500):
        if rnd(1) < 80: clock(m.now + rnd(1) % 50)
        k, t = rnd(1), "%d" % step
        some = list(live)[rnd(2) % len(live)] if live else 0
        if k < 90 or not live:           # a client we do not know: a slot for it, if there is room
            fr = client()
            hit, slot = found(fr, "find new " + t)
            assert not hit
            if slot: make(slot, fr)
        elif k < 170:                    # one we know: its slot, which it holds
            hit, slot = found(live[some], "find known " + t)
            assert hit and slot == some
            held(slot, live[some], True, "known " + t)
        elif k < 190:                    # a slot that is not the packet's: another address, or port
            fr = bytearray(live[some])
            fr[(26, 29, 34, 35)[k & 3]] ^= 1 << (k >> 2 & 7)
            held(some, bytes(fr), False, "other " + t)
        else:                            # one that is given up: no address, the rest as it was
            m.mem[some] = bytes(4) + m.q(some)[4:]
            poke(r, some, bytes(4))
            del live[some]
    idle, size = min(m.idle, 250), sym("PSLOT")
    cases = [[idle] * 16, [255] * 16, [idle] * 15 + [idle + 1], [idle + 1] * 16, [0, 1, 255, 254, 253] + [idle + 2] * 11,
             [255, 0] * 8, [idle + 1, idle + 3, idle + 3, idle + 2] * 4]
    for n, ages in enumerate(cases + [[(0, 1, idle - 1, idle, idle + 1, 200, 254, 255)[rnd(1) & 7] for _ in range(16)]
                                      for _ in range(10)]):
        clock(rnd(1))                    # a full bucket: the one that has been quiet for the longest, if
        for i, age in enumerate(ages):   # that is longer than IDLE, and not 255
            fr = client(80)
            m.mem[env["PT"] + i * size] = fr[26:30] + fr[34:36] + bytes([rnd(1), m.now - age & 255])
            poke(r, env["PT"] + i * size, m.mem[env["PT"] + i * size])
        hit, slot = found(client(80), "find full %d %s" % (n, ages))
        want = max((a for a in ages if a > m.idle and a != 255), default=None)
        assert not hit and slot == (env["PT"] + ages.index(want) * size if want else 0)

def test_conn():
    """`prf` against AES with the round keys at HKS; `ckx` against the cookie's definition;
    `find`, `hold`, `own` against conn.asm's rules (class Conns), through tables that fill:
    slots for new connections, the same slot for the same client, the quietest one's when
    both buckets are full and it has been quiet for longer than IDLE, none if not."""
    env, r, look = table_env(), Run(), []
    table_setup(r)
    hks, FR, keep, out = os.urandom(176), bss("FR_OFF"), r.space(48), r.space(16)
    poke(r, bss("HKS"), hks)
    rnd = lambda n: int.from_bytes(os.urandom(n), "little")
    regs = lambda: [rnd(8) for _ in range(4)]
    for i in range(12):                  # prf: of a frame anywhere, and of nothing but its twelve bytes
        fr = tcp_frame(os.urandom(4), rnd(2), (443, 80)[i & 1], our=os.urandom(4))
        at = r.data(fr) if i else FR
        if not i: poke(r, FR, fr)
        r.call("tv0", 0, at, 0, 0, 0, 0, out, sym("prf"), dump=(out, 16), want=prf_model(hks, fr), name="prf %d" % i)
    assert prf_model(bytes(176), bytes(64)) == aes_rk(bytes(176), bytes(16))
    for i in range(40):                  # ckx: w4 and eq, x0-x3 as they were
        w, seq, notes = rnd(4), rnd(4) if i else 0, rnd(1) & 63
        isn = ((seq - 1 << 14) ^ w) & 0xffffffc0 | notes        # what the SYN-ACK said (`tcp`)
        ack = (isn + 1 + (0, 0, 1 << 14, 64, rnd(4))[i % 5]) & 0xffffffff
        want = ((seq - 1 << 14) ^ w ^ (ack - 1)) & 0xffffffc0
        poke(r, FR, tcp_frame(os.urandom(4), rnd(2), seq=seq, ack=ack))
        poke(r, bss("HKO", 8), struct.pack("<I", w))
        x = regs()
        look.append((r.call("tcon", *x, rnd(8), 0, keep, sym("ckx"), dump=(keep, 40)), x + [want],
                     ZF if want == 0 else 0, ZF, "ckx %d" % i))
        assert i % 5 > 3 or (want == 0) == (i % 5 < 2) and (want & sym("HINT") == 0) == (i % 5 < 3), "ckx cases"
    conn_walk(r, env, hks, look)
    return r.run() + looked(r, look)

class Tm:
    """What timer.asm's routines do to memory, as timer.s has it: the variables (two stretches,
    CLAIMQ apart: `find` writes it), the queue of waiting connections, the SYNs of late and
    their times, FR, a connection's slot, and what the mocks note (test/drv.s). `put` writes
    to the machine and here; `check` asks that the machine has what is here."""
    def __init__(self, r, env, slot):
        self.r, self.mask = r, env["TMMASK"]
        n, b = self.mask + 1, env["bss"]
        self.m = {"b0": [BSS, bytearray(b[:0x38])], "b1": [BSS + 0x40, bytearray(b[0x40:])],
                  "q": [env["TQB"], bytearray(64 * n)], "tmt": [env["TMT"], bytearray(4 * n)],
                  "tmf": [env["TMF"], bytearray(128 * n)], "fr": [bss("FR_OFF"), bytearray(128)],
                  "slot": [slot, bytearray(sym("TSLOT"))], "dbg": [bss("DBG"), bytearray(32)]}
        self.hko, self.path = bytes(16), []
    def did(self, what): self.path.append(what)                  # (which way a routine went)
    def at(self, name, off=0):           # a variable or a field: which stretch, where in it
        if name in self.m: return self.m[name][1], off
        a = sym(name) + off
        return (self.m["b0"][1], a) if a < 0x38 else (self.m["b1"][1], a - 0x40)
    def get(self, name, off=0, n=4):
        b, a = self.at(name, off)
        return int.from_bytes(b[a:a + n], "little")
    def set(self, name, x, off=0, n=4):  # (here only: what a routine is to do)
        b, a = self.at(name, off)
        if not isinstance(x, (bytes, bytearray)): x = (x % (1 << 8 * n)).to_bytes(n, "little")
        assert a + len(x) <= len(b)
        b[a:a + len(x)] = x
        return b, a, len(x)
    def put(self, name, x, off=0, n=4):
        b, a, n = self.set(name, x, off, n)
        base = next(v[0] for v in self.m.values() if v[1] is b)
        poke(self.r, base + a, b[a:a + n])
    def check(self, name, which=("b0", "b1", "q", "fr", "slot", "dbg")):
        for k in which:
            self.r.call("tnop", dump=(self.m[k][0], len(self.m[k][1])), want=bytes(self.m[k][1]), name="%s: %s" % (name, k))
    def trash(self): self.set("dbg", self.get("dbg", 24, 8) + 1, 24, 8)   # (a mock was called)
    def entry(self, i): return (i & self.mask) * 64
    # --- the routines ---
    def tarm(self):
        qh, qt, q, s = self.get("TQH"), self.get("TQT"), self.m["q"][1], self.m["slot"][1]
        if (qt - qh) % (1 << 32) > self.mask: return
        e = self.entry(qt)
        q[e:e + 64] = self.m["fr"][1][:64]
        q[e + sym("T_TIME"):e + sym("T_TIME") + 4] = self.get("TNOW").to_bytes(4, "little")
        q[e + sym("T_ACK"):e + sym("T_ACK") + 4] = s[sym("C_ACK"):sym("C_ACK") + 4]
        q[e + sym("T_TRY"):e + sym("T_TRY") + 8] = (sym("E_RTO") << 56).to_bytes(8, "little")
        q[e + sym("T_RTO")] = s[sym("C_RTO")]    # (T_VAIN as FR has it; from T_TRY: no flags, P_WIN = 0, P_MORE = 0, P_EV = E_RTO)
        self.set("TQT", qt + 1)
        s[sym("C_FL2")] |= sym("F_ARMED")
    def tnote(self):
        n, t, fr = self.get("RXLEN", n=2), (self.get("RXLEN") + (1 << 16)) % (1 << 32), self.m["fr"][1]
        if n > 120 or t >> 16 & 4: return   # (which time the next one is: 1 to 3, and that is all)
        p = int.from_bytes(self.hko[12:], "little") & self.mask
        self.set("tmt", self.get("TNOW") | 1, 4 * p)
        self.m["tmf"][1][128 * p:128 * p + 8] = struct.pack("<II", n, t)   # (t: RXLEN then)
        self.m["tmf"][1][128 * p + 8:128 * p + 8 + n] = fr[:n]
    def note(self, k, x, n=1):           # (what a mock notes; k = None: only that it was called)
        if k is not None: self.set("dbg", x, k, n)
        self.trash()
    def tqrun(self):
        qh, qt, q, fr, s = self.get("TQH"), self.get("TQT"), self.m["q"][1], self.m["fr"][1], self.m["slot"][1]
        FL2, ACK, EV, u32 = sym("C_FL2"), sym("C_ACK"), sym("P_EV"), lambda b: int.from_bytes(b, "little")
        if qh == qt: return self.did("nobody")
        self.set("TQH", qh + 1)
        ent = bytes(q[self.entry(qh):self.entry(qh) + 64])
        waited = (self.get("TNOW") - u32(ent[38:42])) % (1 << 32)
        if waited < 1 << 15 and waited < (ent[0] << 5 << (ent[sym("T_VAIN")] & 31)) % (1 << 32):
            self.set("TQT", qt + 1)      # not yet: to the back
            q[self.entry(qt):self.entry(qt) + 64] = ent
            return self.did("back")
        fr[:64] = ent                    # due: with P_ADV = 0 (P_WIN = 0, P_MORE = 0, P_EV = E_RTO:
        fr[0:4] = bytes(4)               # `tarm` put them in the entry)
        who = bytes(fr[26:30] + fr[34:36])
        if bytes(s[:6]) != who or fr[36] == 0: return self.did("gone")   # (`find`: no such connection)
        now, old = self.get("NOW", n=1), s[7]
        s[7] = now                       # `hold`
        s[FL2] &= ~sym("F_ARMED")
        self.note(None, 0)               # `sm`
        self.did("flight" if self.get("dbg", 0, 1) else "another")
        if self.get("dbg", 0, 1):
            self.note(None, 0)           # `geom`
            self.did("has all")
            if (self.get("TXEND") + (s[FL2] >> 1 & 1)) % (1 << 32) != u32(s[ACK:ACK + 4]):
                tries = fr[sym("T_VAIN")] + 1
                if s[ACK:ACK + 4] != fr[42:46]: fr[EV], tries = 0, 0
                self.path[-1] = "vain %d" % tries if tries else "moved"
                if tries > 6:
                    tries = 6
                    self.path[-1] = "silent" if (now - old) & 0xfe else "capped"
                if self.path[-1] == "silent":                    # `tcp_reset`: the slot is free after it,
                    self.set("dbg", self.get("dbg", 4, 1) + 1, 4, 1)   # and it comes back as `tcp_tx` does
                    s[0:4], s[7] = bytes(4), 0xa5
                    self.note(16, self.m["slot"][0], 8)
                else:
                    fr[sym("T_VAIN")] = tries                    # `tcp_tx`
                    self.set("dbg", bytes([self.get("dbg", 1, 1) + 1 & 255, tries, fr[EV]]), 1)
                    self.set("dbg", self.m["slot"][0], 16, 8)
                    if self.get("dbg", 7, 1) & 2: s[0:4], s[7] = bytes(4), 0xa5; self.did("ended")   # (what `tcp_tx` may do)
                    if self.get("dbg", 7, 1) & 1: self.tarm(), self.did("armed again")
                    self.note(None, 0)
        if bytes(s[:6]) == who: s[7] = old
    def tidle(self, now):
        self.set("TNOW", now)
        self.set("NOW", now >> 17, n=1)
        hand, fr = self.get("THAND"), self.m["fr"][1]
        while True:
            p, hand = hand & self.mask, hand + 1
            self.set("THAND", hand)
            t = self.get("tmt", 4 * p)
            if t and (now - t + (1 << 31)) % (1 << 32) - (1 << 31) >= 512: break
            if hand & 7 == 0: return self.did("none due")
        if now == self.get("TLAST"): return self.did("one this tick")
        self.did("answered")
        self.set("TLAST", now)
        self.set("tmt", 0, 4 * p)
        e = bytes(self.m["tmf"][1][128 * p:128 * p + 128])
        n = int.from_bytes(e[:4], "little")                          # (its length, then which time: dwords)
        self.set("RXLEN", e[4:8])                                    # (and which time: `tnote`)
        fr[:n] = e[8:8 + n]
        fr[38:42], fr[42:46] = fr[38:42][::-1], fr[42:46][::-1]
        self.set("dbg", bytes([self.get("dbg", 5, 1) + 1 & 255, e[6]]), 5)     # `tcp_sums`, with RXLEN
        self.set("dbg", fr[46] >> 2 & 0x3c, 8)
        self.note(12, e[4:8], 4)

def timer_runs(r, t, client, queue, rnd):
    """tqrun: nobody waits; one that is not due goes to the back; one that is: its frame in
    FR, and then by what `find`, `sm` and the connection say: nothing, `tcp_tx` (for an ack
    that has moved, or in vain once more), or `tcp_reset` for a client that has gone."""
    pick = lambda *x: x[rnd(2) % len(x)]
    due = dict(n=1, mine=True, port=443, wait=1, sm=1, end=5, tack=0)     # (one that `tcp_tx` is for)
    sure = 2 * [dict(n=0), dict(n=2, wait=-1, tries=0), dict(due, mine=False), dict(due, port=80), dict(due, sm=0),
                dict(due, end=0), dict(due, tack=1)]
    sure += [dict(due, tries=k, quiet=q, again=k & 1) for k in range(7) for q in (0, 1, 2, 200)]
    sure += [dict(due, tries=k, quiet=3, again=2 + k) for k in range(2)]
    for i in range(230):
        f = sure[i] if i < len(sure) else {}
        opt = lambda k, *x: f[k] if k in f else pick(*x)
        fr = client(opt("mine", True, True, True, True, False), opt("port", 443, 443, 443, 443, 80))
        now, tries = rnd(4), opt("tries", *range(7), 6, 6)
        rto = pick(1, 16, 255, rnd(1) | 1) if f else pick(0, 1, 16, 255, rnd(1))
        need = rto << 5 << tries         # so long it is to wait: how long it has (-1, 0, 1: about that)
        wait = (need + opt("wait", -1, -1, 0, 1, (1 << 15) - 1 - need, (1 << 15) - need, rnd(4))) % (1 << 32)
        ack, fin, ent = rnd(4), rnd(1) & 1, bytearray(fr[:64])
        ent[sym("T_TIME"):sym("T_TIME") + 4] = struct.pack("<I", (now - wait) % (1 << 32))
        ent[sym("T_ACK"):sym("T_ACK") + 4] = struct.pack("<I", (ack + opt("tack", 0, 0, 0, 1, rnd(4))) % (1 << 32))
        ent[sym("T_TRY"):sym("T_TRY") + 8] = (sym("E_RTO") << 56).to_bytes(8, "little")   # (as `tarm` makes it)
        ent[sym("T_VAIN")] = tries
        ent[sym("T_RTO")] = rto
        queue(opt("n", 0, 1, 1, 2, 3, t.mask, t.mask + 1), bytes(ent))
        slot = t.m["slot"][1]
        slot[sym("C_FL2")] = slot[sym("C_FL2")] & ~2 | fin << 1
        slot[sym("C_ACK"):sym("C_ACK") + 4] = struct.pack("<I", ack)
        t.put("NOW", rnd(1), n=1)
        slot[sym("C_AGE")] = (t.get("NOW", n=1) - opt("quiet", 0, 1, 2, 3, 200, 255)) & 255
        t.put("slot", slot)
        t.put("TXEND", ack - fin + opt("end", 0, 0, 1, -1, rnd(4)))
        t.put("TNOW", now)
        t.put("dbg", bytes([opt("sm", 1, 1, 1, 1, 0)]), 0)
        t.put("dbg", bytes([opt("again", 0, 0, 1, 1, 2, 3)]), 7)
        t.put("fr", os.urandom(128))
        r.call("tqrun", s={24: rnd(8)}, name="tqrun %d" % i)
        t.tqrun()
        t.check("tqrun %d (%s)" % (i, ", ".join(t.path[-3:])))
    ways = ["nobody", "back", "gone", "another", "has all", "moved", "silent", "capped", "armed again", "ended"]
    ways += ["vain %d" % n for n in range(1, 7)]
    assert all(t.path.count(w) >= 2 for w in ways), {w: t.path.count(w) for w in ways}

def timer_syns(r, t, look, kept3, rnd):
    """tnote: which SYN is kept, where, with what; tidle (the clock at 0: CNTDIV is huge):
    which places it looks at, which SYN it finds due, and what `tcp_sums` then gets."""
    pick, M = lambda *x: x[rnd(2) % len(x)], 1 << 32
    syn = lambda: tcp_frame(os.urandom(3) + b"\x04", rnd(2), pick(443, 80), seq=rnd(4), ack=rnd(4), n=128, fl=2)
    def noted(n, tries, now, name):      # tnote for a SYN of n bytes in FR; returns its place
        fr = bytearray(syn())
        fr[46] = pick(0x50, 0x60, 0xa0, 0xf0)
        t.hko = os.urandom(16)
        poke(r, bss("HKO"), t.hko)
        t.put("fr", fr)
        t.put("RXLEN", n | tries << 16)
        t.put("TNOW", now)
        kept3("tnote", name)
        t.tnote()
        t.check(name, ("b0", "b1", "tmt", "tmf", "fr"))
        return int.from_bytes(t.hko[12:], "little") & t.mask, bytes(fr)
    for i in range(36):
        noted((54, 74, 120, 121, 200, 60)[i % 6] if i < 24 else 54 + rnd(1) % 67, i // 6 % 4 if i < 24 else rnd(1) % 4,
              rnd(4), "tnote %d" % i)
    t.put("CNTDIV", 1 << 62, n=8)
    for i in range(70):                  # tidle: eight places, with what may be in them
        hand = rnd(4)
        g = (hand & t.mask & ~7) * 4     # (the group of eight that `tidle` gets to, or to the end of)
        times = [pick(0, 0, 0, 1, -1, -100, -511, -512, -600, 1 << 31, (1 << 31) + 513, rnd(4)) % M for _ in range(8)]
        if i < 8: times = [0] * 8
        t.put("tmt", struct.pack("<8I", *times), g)
        place = lambda n: struct.pack("<II", n, n | (1 + rnd(1) % 3) << 16) + syn()[:120]   # (as `tnote` makes it)
        t.put("tmf", b"".join(place(54 + rnd(1) % 67) for _ in range(8)), g * 32)
        t.put("THAND", hand)
        t.put("TLAST", pick(0, 7, rnd(4) | 1, rnd(4) | 1))
        r.call("tidle", s={24: rnd(8)}, name="tidle %d" % i)
        t.tidle(0)
        t.check("tidle %d (%s)" % (i, t.path[-1]), ("b0", "b1", "tmt", "tmf", "fr", "dbg"))
    for i in range(6):                   # and a SYN from `tnote` to `tcp_sums`: as it came
        n = (74, 54, 120, 66, 74, 90)[i]
        p, fr = noted(n, (0, 0, 1, 2, 0, 0)[i], -600 - i, "tnote before tidle %d" % i)
        t.put("THAND", (rnd(4) & ~t.mask | p) - rnd(1) % (p % 8 + 1))
        t.put("tmt", bytes(4 * (p % 8)), 4 * (p & ~7))                       # (nothing before it in its eight)
        t.put("TLAST", 1)
        r.call("tidle", name="tidle after tnote %d" % i)
        t.tidle(0)
        t.check("tidle after tnote %d" % i, ("b0", "b1", "tmt", "tmf", "fr", "dbg"))
        want = fr[:38] + fr[38:42][::-1] + fr[42:46][::-1] + fr[46:n]
        assert t.path[-1] == "answered" and bytes(t.m["fr"][1][:n]) == want and t.get("dbg", 6, 1) == (1, 1, 2, 3, 1, 1)[i]
        assert t.get("dbg", 8) == (fr[46] >> 4) * 4 and t.get("dbg", 12) == n | (1, 1, 2, 3, 1, 1)[i] << 16
    assert all(t.path.count(w) >= 3 for w in ("none due", "one this tick", "answered")), t.path

def timer_clock(env):
    """clock as time passes (a QEMU of its own): w4 = TNOW = the counter by CNTDIV, NOW = bits
    17-24 of that, x0-x2 kept, never backwards; and a SYN that `tnote` kept is answered
    again by `tidle` once, a quarter of a second after it came and not before."""
    r, seen, M, FR = Run(), [], 1 << 32, bss("FR_OFF")
    table_setup(r)
    rnd = lambda n: int.from_bytes(os.urandom(n), "little")
    keep, u32 = r.space(48), lambda c: struct.unpack("<I", r.res[c][2])[0]
    for div in (env["CNTDIV"], 1, 3, (1 << 32) + 1, env["CNTDIV"]):
        poke(r, bss("CNTDIV"), struct.pack("<Q", div))
        for i in range(4):
            x, a = [rnd(8) for _ in range(5)], r.call("tpct")
            c, b = r.call("tcon", *x, 0, keep, sym("clock"), dump=(keep, 40)), r.call("tpct")
            seen.append((div, x, a, c, b, r.call("tnop", dump=(bss("TNOW"), 4)), r.call("tnop", dump=(bss("NOW"), 1))))
    r.call("tpatch", sym("tcp_sums"), sym("msums"))
    fr, hko = bytearray(tcp_frame(os.urandom(4), rnd(2), seq=rnd(4), ack=rnd(4), n=128, fl=2)), os.urandom(16)
    fr[46] = 0xa0
    poke(r, FR, fr)
    poke(r, bss("RXLEN"), struct.pack("<I", 74))
    poke(r, bss("HKO"), hko)
    r.call("clock")
    r.call("tnote")
    t0 = r.call("tnop", dump=(bss("TNOW"), 4))
    for _ in range(12): r.call("tidle")                          # (8 places a turn, 64 places)
    early = r.call("tnop", dump=(bss("DBG"), 32))
    r.call("twait", 300)
    poke(r, FR, os.urandom(128))
    for _ in range(12): r.call("tidle")
    late, last = r.call("tnop", dump=(bss("DBG"), 32)), r.call("tnop", dump=(bss("TLAST"), 4))
    back = r.call("tnop", dump=(FR, 74))
    place = r.call("tnop", dump=(env["TMT"] + 4 * (int.from_bytes(hko[12:], "little") & env["TMMASK"]), 4))
    bad, was = r.run(), None
    def fail(what):
        nonlocal bad
        bad += 1
        print("FAIL clock: " + what)
    for div, x, a, c, b, v, w in seen:
        got = struct.unpack("<5Q", r.res[c][2])
        lo, hi = r.res[a][0] // div % M, r.res[b][0] // div % M
        if (got[4] - lo) % M > (hi - lo) % M: fail("CNTDIV = %d: %d is not between %d and %d" % (div, got[4], lo, hi))
        if u32(v) != got[4] % M or r.res[w][2][0] != got[4] >> 17 & 255: fail("TNOW or NOW is not as x4 = %#x says" % got[4])
        if list(got[:3]) != x[:3]: fail("x0-x2 are not kept")
        if was is not None and was[0] == div and (got[4] - was[1]) % M >> 31: fail("backwards")
        was = (div, got[4])
    ticks = [got for div, x, a, c, b, v, w in seen[:4] for got in [struct.unpack("<5Q", r.res[c][2])[4]]]
    if not 0 < ticks[0] < 2048 * 600: fail("%d ticks of 1/2048 s since the machine began?" % ticks[0])
    n0, n1, when = r.res[early][2][5], r.res[late][2], (u32(last) - (u32(t0) | 1)) % M
    if n0 > 1 or n1[5] != 1 or when < 512 or when >> 31: fail("a SYN answered again %d times, %d ticks after it came" % (n1[5], when))
    want = fr[:38] + fr[38:42][::-1] + fr[42:46][::-1] + fr[46:74]
    if r.res[back][2] != want or n1[6] != 1 or n1[8:16] != struct.pack("<II", 40, 74 | 1 << 16) or u32(place):
        fail("the SYN did not come back as it was: which time %d, x2, RXLEN %s" % (n1[6], n1[8:16].hex()))
    return bad

def test_timer():
    """`clock` against the counter; `tqslot`, `tarm`, `tqrun`, `tnote`, `tidle` against
    timer.asm's rules (class Tm), with mocks where `tcp` would be (test/drv.s): the queue of
    connections that wait for an ack, who is due and what is done about it, the SYNs of
    late and which is answered again when."""
    env = table_env()
    bad = timer_clock(env)
    r, look, TS = Run(), [], sym("TSLOT")
    table_setup(r)
    for a, b in (("sm", "msm"), ("geom", "mgeom"), ("tcp_tx", "mtx"), ("tcp_reset", "mrst"), ("tcp_sums", "msums")):
        r.call("tpatch", sym(a), sym(b))
    t = Tm(r, env, env["TT"] + 5 * TS)   # (the slot: one of the one bucket TLS is to have here)
    t.put("TT", 1, 8, 8)
    rnd = lambda n: int.from_bytes(os.urandom(n), "little")
    keep, mask = r.space(48), env["TMMASK"]
    for i in range(8):                   # tqslot: the place for a number
        x = [rnd(8) for _ in range(5)]
        r.call("tcon", *x, 0, keep, sym("tqslot"), dump=(keep, 40), name="tqslot %d" % i,
               want=struct.pack("<5Q", env["TQB"] + ((x[4] & mask) << 6), x[1], x[2], x[3], x[4]))
    def client(mine=True, port=443):     # a frame, and the slot as its connection's (or another's)
        fr = tcp_frame(os.urandom(3) + b"\x02", rnd(2), port, seq=rnd(4), ack=rnd(4), n=128)
        s = bytearray(os.urandom(TS))
        s[:6] = fr[26:30] + fr[34:36] if mine else os.urandom(3) + b"\x03" + fr[34:36]
        t.put("fr", fr)
        t.put("slot", s)
        return fr
    def queue(n, head=None):             # n waiting connections, the first of them `head`
        qh = rnd(4) if rnd(1) & 3 else -(rnd(1) % 3) % (1 << 32)   # (the numbers go round as well)
        t.put("TQH", struct.pack("<II", qh, (qh + n) % (1 << 32)))
        q = bytearray(os.urandom(64 * (mask + 1)))               # (places that are not in it too)
        if head and n: q[t.entry(qh):t.entry(qh) + 64] = head
        t.put("q", q)
    def kept3(fn, name):                 # fn, which keeps x3, for the connection in the slot
        x = [rnd(8) for _ in range(5)]
        look.append((r.call("tcon", *x, 0, keep, sym(fn), s={24: t.m["slot"][0]}, dump=(keep, 48)),
                     [None, None, None, x[3], None, t.m["slot"][0]], 0, 0, name))
    for i, n in enumerate([0, 1, 2, mask - 1, mask, mask + 1, mask + 1] + [rnd(1) % (mask + 2) for _ in range(12)]):
        client()                         # tarm: joins, unless the queue is full
        queue(n)
        t.put("TNOW", rnd(4))
        t.put("fr", bytes([rnd(1) % 7]), sym("T_VAIN"))   # (how often in vain: as FR has it)
        kept3("tarm", "tarm %d" % i)
        t.tarm()
        t.check("tarm %d, %d wait" % (i, n))
    timer_runs(r, t, client, queue, rnd)
    timer_syns(r, t, look, kept3, rnd)
    return bad + r.run() + looked(r, look)


def test_tcp():
    """tcp (src/tcp.s) against a model of k15's tcp.asm, with the routines it calls played by
    the test (test/tcpt.py, `tmock` in test/drv.s): 10,000 frames and timer turns of every kind."""
    sys.dont_write_bytecode = True               # (no test/__pycache__ in the tree)
    import tcpt
    bad = 0
    for seed in range(1, 21):
        b, skipped, cases = tcpt.run(sys.modules[__name__], seed, 500)
        bad += b
    return bad

def tcpnet_check(r, raw, lo, req, got, front):
    """What test_tcpnet's run left: the wire's frames (a pcap file), the tables, the variables."""
    bad, M, TSLOT, PSLOT = 0, 0xffffffff, sym("TSLOT"), sym("PSLOT")
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL tcpnet:", what)
    def csum(b):
        s = sum(struct.unpack("<%dH" % ((len(b) + 1) // 2), b + bytes(len(b) % 2)))
        while s >> 16: s = (s & 0xffff) + (s >> 16)
        return s
    frames, at = [], 24
    while at + 16 <= len(raw):
        sec, usec, n = struct.unpack_from("<3I", raw, at)
        frames.append((sec + usec / 1e6, raw[at + 16:at + 16 + n])); at += 16 + n
    mac, ours, cons = bytes.fromhex("525400123456"), bytes([10, 0, 2, 15]), {}
    ask = next((f for t, f in frames if f[12:14] == b"\x08\x06" and f[20:22] == b"\0\1" and f[38:42] == ours), None)
    if not ask or ask[6:12] + mac + b"\x08\x06" + ask[14:20] + b"\0\2" + mac + ours + ask[22:32] not in [f for t, f in frames]:
        fail("no ARP reply: %s" % [f.hex() for t, f in frames if f[12:14] == b"\x08\x06"])
    for t, f in frames:                          # TCP, by client port and ours: (from us?, seq, ack, flags, options, data, ..)
        if f[12:14] != b"\x08\x00" or f[23] != 6: continue
        tot, hl = struct.unpack_from(">H", f, 16)[0], f[46] >> 2 & 60
        sp, dp, seq, ack = struct.unpack_from(">HHII", f, 34)
        mine = f[6:12] == mac
        if mine:
            if csum(f[14:34]) != 0xffff: fail("an IP header's checksum")
            if csum(f[26:34] + bytes([0, 6]) + struct.pack(">H", tot - 20) + f[34:14 + tot]) != 0xffff: fail("a TCP checksum")
            if f[26:30] != ours or len(f) != 14 + tot: fail("a frame of ours: %s" % f.hex())
        cons.setdefault((dp, sp) if mine else (sp, dp), []).append((mine, seq, ack, f[47], f[54:34 + hl], f[34 + hl:14 + tot], f, t))
    tabs, var, hks = (r.res[i][2] for i in (-3, -2, -1))
    page, seen, live = open(build + "/page80.bin", "rb").read(), [], None
    for (cport, port), segs in sorted(cons.items()):
        syn, mine = segs[0], [s for s in segs if s[0]]
        if syn[0] or syn[3] != 2: fail("port %d: begins with %s" % (port, syn[6].hex())); continue
        if port == 81:
            seen.append("81")
            if mine: fail("port 81 is answered: %s" % [s[1:6] for s in mine])
            continue
        # (a SYN-ACK once more, a quarter of a second on, is `tidle`'s: the machine was busy)
        mine = [s[1:6] for i, s in enumerate(mine) if not (i and s[3] == 0x12 and s[1:6] == mine[0][1:6] and s[7] - mine[0][7] > .2)]
        isn, opt, mss, shift, fin = syn[1], syn[4], 536, 0, any(not s[0] and s[3] & 1 for s in segs)
        while len(opt) > 1 and opt[0]:           # what the SYN says its sender takes: `.Lsyn`
            if opt[0] == 1: opt = opt[1:]; continue
            if opt[0] == 2 and opt[1] == 4: mss = opt[2] << 8 | opt[3]
            if opt[0] == 3 and opt[1] == 3: shift = min(opt[2], 14)
            opt = opt[max(opt[1], 2):]
        mss = min(mss, struct.unpack_from(">H", syn[6], 48)[0])
        size = (mss >= 536) + (mss >= 1220) + (mss >= 1440)
        W = struct.unpack_from("<I", prf_model(hks, syn[6]), 8)[0]
        ck = ((W ^ isn << 14) & 0xffffffc0) + size + shift * 4
        want = [(ck, isn + 1 & M, 0x12, b"\2\4\5\xb4" + b"\1\3\3\0" * (shift > 0), b"")]
        if not any(not s[0] and s[3] & 16 and s[1] == isn + 1 & M and s[2] == ck + 1 & M for s in segs):
            fail("port %d: no ACK from the client" % port)
        data = any(not s[0] and s[5] for s in segs)
        if port == 443 and data:                 # the TLS client's: what we sent follows on, and ends with our FIN
            seen.append("tls")
            nxt = ck + 1 & M
            for s in mine[1:]:
                if s[0] != nxt: fail("port 443: a segment from %#x where %#x is next" % (s[0], nxt))
                nxt = s[0] + len(s[4]) + (s[2] & 1) & M
            if mine[:1] != want or len(mine) < 3 or mine[-1][2] & 1 != fin or nxt - ck - 1 & M < len(front["head"]) + front["length"]:
                fail("port 443: we sent %s" % [(hex(s[0]), hex(s[1]), s[2], len(s[4])) for s in mine])
            continue
        if port == 80:                           # the page, cut as the client takes it; the request's last byte
            n = (216, 536, 1220, 1440)[size]     # is acknowledged when the client has it all
            cut = [page[i:i + n] for i in range(0, len(page), n)]
            for i, c in enumerate(cut):
                want.append((ck + 1 + i * n & M, isn + len(req) + (len(cut) == 1) & M, 0x18 if c is cut[-1] else 0x10, b"", c))
            if len(cut) > 1: want.append((ck + 1 + len(page) & M, isn + 1 + len(req) & M, 0x10, b"", b""))
        sent, took = (len(page), len(req)) if port == 80 else (0, 0)
        if fin: want.append((ck + 1 + sent & M, isn + 2 + took & M, 0x11, b"", b""))
        seen.append("%d %s" % (port, fin))
        if mine != want: fail("port %d: we sent\n  %s, not\n  %s" % (port, mine, want))
        if port == 443 and not fin: live = syn[6], struct.pack(">4BH", 10, 0, 2, 2, cport), isn + 1 & M, ck + 1 & M, size, shift
    if sorted(seen) != sorted(["81", "80 True", "443 True", "443 False", "tls"]): fail("connections: %s" % seen)
    if got.get(80) != page: fail("port 80 said %r %s" % (got.get(80), got.get("x")))
    body = (got.get(443) or b"")[len(front["head"]):]
    if (got.get("tls"), (got.get(443) or b"")[:len(front["head"])], len(body), hashlib.sha256(body).hexdigest()) != (
            ("TLSv1.3", "TLS_AES_128_GCM_SHA256"), front["head"].encode("latin-1"), front["length"], front["sha256"]):
        fail("port 443 said %r %r %s" % (got.get("tls"), (got.get(443) or b"")[:300], got.get("x")))
    # The tables at the end: one slot is in use, the open connection's, as `.Lmake` made it, in a bucket of its hash
    (tt, nbt), (pt, nbp) = (struct.unpack_from("<2Q", var, sym(n)) for n in ("TT", "PT"))
    used = [(a, tabs[a - lo:a - lo + size]) for base, nb, size in ((tt, nbt, TSLOT), (pt, nbp, PSLOT))
            for a in range(base, base + nb * 16 * size, size) if tabs[a - lo:a - lo + 4] != bytes(4)]
    if len(used) != 1 or not live: return fail("slots at the end: %s (%s)" % ([(hex(a), s.hex()) for a, s in used], live)) or bad
    (a, s0), C = used[0], lambda n, k: struct.unpack_from(k, used[0][1], sym(n))[0]
    if (s0[:6], C("C_NXT", "<I"), C("C_SND", "<I"), C("C_ACK", "<I")) != live[1:3] + live[3:4] * 2 or (
            C("C_FLG", "B"), C("C_FL2", "B"), C("C_ST", "<I"), C("C_LEN", "<H")) != (live[4] * 4, live[5] << 4, 0, 0):
        fail("the slot at the end: %s" % s0.hex())
    if not any(a in b for b in Conns({"TT": tt, "PT": pt}, hks, nbt, nbp).buckets(live[0])[1]): fail("the slot is at %#x" % a)
    return bad

def test_tcpnet():
    """The whole of it on the wire, as `poll` runs it (test/drv.s: `tnet`), with QEMU's user network as its
    client. ARP is answered. Connections to ports 443 and 80 are made: SYN, a SYN-ACK whose number is the
    cookie, ACK (which makes the slot: one connection stays open to show it). Port 80 answers a request with
    its page, in segments that leave the request's last byte unacknowledged until the client has them all; a
    real TLS client gets the front page; a client's FIN gets ours, and the slot is free again. A port nobody
    serves gets no answer. Every segment we send has the numbers and flags tcp.asm gives it, and its
    checksums right."""
    import json, ssl
    r, lo, TSLOT, PSLOT = Run(), 0x46000000, sym("TSLOT"), sym("PSLOT")
    table_setup(r, lo)
    r.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym("secrets"))
    r.call("tnet", 0x44000000, 0, 40, dump=(lo, 2 << 20), name="tables")
    r.call("tnop", dump=(BSS, 0xe0))
    r.call("tnop", dump=(bss("HKS"), 176))
    guest, ports, socks = (443, 80, 81), [], []
    for i in guest:                              # ports of this machine that are free
        s = socket.socket(); s.bind(("127.0.0.1", 0)); ports.append(s.getsockname()[1]); socks.append(s)
    for s in socks: s.close()
    name, ca, front = open(build + "/name").read(), open(build + "/ca.pem").read(), json.load(open(build + "/site.json"))["paths"]["/"]
    ctx = ssl.create_default_context(cafile=build + "/ca.pem" if ca else None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT  # (as tools/smoke.py)
    req, got, keep = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", {}, []
    with tempfile.TemporaryDirectory() as d:
        pcap = d + "/net.pcap"
        def during(p):
            end = time.time() + 30               # (the card is ready: its first frame is there)
            while time.time() < end and (not os.path.exists(pcap) or os.path.getsize(pcap) < 40): time.sleep(.02)
            def quiet(n=-1):                     # (no frame for a fifth of a second)
                while n != os.path.getsize(pcap) and time.time() < end: n = os.path.getsize(pcap); time.sleep(.2)
            c = []
            try:
                c += [socket.create_connection(("127.0.0.1", ports[i]), timeout=5) for i in (0, 1, 0)]
                keep.append(c.pop())             # (the second to port 443: open until QEMU is gone)
                c[1].sendall(req)
                got[80] = b""
                while len(got[80]) < sym("P80_LEN"): got[80] += c[1].recv(4096) or 1 // 0
                with ctx.wrap_socket(socket.create_connection(("127.0.0.1", ports[0]), timeout=10), server_hostname=name) as t:
                    got["tls"], got[443] = (t.version(), t.cipher()[0]), b""
                    t.sendall(b"GET / HTTP/1.1\r\nHost: " + name.encode() + b"\r\n\r\n")
                    while len(got[443]) < len(front["head"]) + front["length"]: got[443] += t.recv(4096) or 1 // 0
                    got["tlsport"] = t.getsockname()[1]
                    quiet()                      # (its acks are out before it closes)
            except Exception as x: got["x"] = repr(x)
            quiet()
            for s in c: s.close()
            quiet()                              # (and when all that is done, the port nobody serves:
            keep.append(socket.create_connection(("127.0.0.1", ports[2]), timeout=5))  # `tnet` ends)
        bad = r.run(cpu="max", timeout=90, during=during, qemu=[
            "-global", "virtio-mmio.force-legacy=false", "-netdev",
            "user,id=n0,net=10.0.2.0/24,host=10.0.2.2,restrict=on," + ",".join(
                "hostfwd=tcp:127.0.0.1:%d-10.0.2.15:%d" % (q, g) for q, g in zip(ports, guest)),
            "-device", "virtio-net-device,netdev=n0", "-object", "filter-dump,id=f,netdev=n0,file=" + pcap])
        raw = open(pcap, "rb").read()
    for s in keep: s.close()
    return bad + tcpnet_check(r, raw, lo, req, got, front)

if __name__ == "__main__":
    which = sys.argv[2:] or [n[5:] for n in list(globals()) if n.startswith("test_")]
    fail = 0
    for n in which:
        bad = globals()["test_" + n]()
        print("%s %s" % ("FAIL" if bad else "ok  ", n))
        fail += bad
    sys.exit(1 if fail else 0)
