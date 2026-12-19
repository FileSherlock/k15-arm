"""unit.py BUILD [name ...]: routines of the image, one by one, in QEMU (virt, Cortex-A72,
EL2), against Python. test/drv.s runs the calls this file lists and writes what they left.
Each test_* function below makes calls and says what must come out; `make test`."""
import hashlib, hmac as HM, os, random, re, select, socket, struct, subprocess, sys, tempfile, time

IN, OUT, BSS, LOAD = 0x42000000, 0x43000000, 0x41000000, 0x40000000
build = sys.argv[1]
# (nm: the Makefile's rule: binutils unpacked in toolchain/usr, otherwise the system's; or X, as make has it)
TC = "toolchain/usr"
nm = subprocess.run([os.environ.get("X", (TC + "/bin/" if os.path.isdir(TC + "/bin") else "") + "aarch64-linux-gnu-") + "nm",
                     build + "/os.elf"], capture_output=True, text=True, check=True,
                    env=dict(os.environ, LD_LIBRARY_PATH=os.path.abspath(TC + "/lib/x86_64-linux-gnu"))).stdout
SYM = {p[2]: (int(p[0], 16), p[1]) for p in (l.split() for l in nm.splitlines()) if len(p) == 3}
# What the image has behind its system (k15's tools/mkimage.py: the descriptor, the key, EECERT,
# the site), as names too: where SITE and EECERT are, and the numbers the code reads there.
sys.path.insert(0, os.path.join(os.environ.get("K15", "../k15"), "tools"))
import mkimage
DESC = mkimage.descriptor(open(build + "/kernel8.img", "rb").read(), SYM["DESC"][0] - SYM["_start"][0])
SYM["SITE"] = (SYM["robase"][0] + DESC["SITE_OFF"], "r")
SYM["EECERT"] = (SYM["DESC"][0] + mkimage.D_EECERT, "r")
SYM["IP6"] = (SYM["DESC"][0] + mkimage.DESC_AT["IP6"], "r")
SYM.update((n, (DESC[n], "a")) for n in ("EECERT_LEN", "SITE_LEN", "PT_MASK", "AT_OFF", "A_404", "A_405", "A_400",
                                         "P80_OFF", "P80_LEN", "HS_SHIFT"))

def sym(n):
    """Where a routine is as loaded, or what an equate says."""
    a, k = SYM[n]
    return a if k in "aA" else a + LOAD
def bss(n, off=0): return BSS + sym(n) + off
def ro(n): return sym(n)
CRYPTO = "CRYPTO" in SYM                 # the image is for a processor with AES, PMULL and SHA2 instructions (make CRYPTO=1)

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

def steady(calls):
    """calls: (routine, its arguments, what x19 points at), run one after the other in a QEMU
    that counts instructions (-icount: with -cpu max the counter `tcnt` reads goes by them);
    an argument that is bytes is their address. How many of the routines took more of them in
    one call than in another: what a routine is given must not show in how long it takes."""
    r, cnt = Run(), {}
    for n, x, s in calls:
        a = r.call("tcnt")
        r.call(n, *(v if isinstance(v, int) else r.data(v) for v in x), s={19: r.data(s)})
        cnt.setdefault(n, []).append((a, r.call("tcnt")))
    bad = r.run(cpu="max", more=("-icount", "shift=0"))
    for n, l in cnt.items():
        took = {r.res[b][0] - r.res[a][0] for a, b in l}
        if len(took) != 1:
            bad += 1
            print("FAIL %s: how long it takes depends on what it is given:" % n, sorted(took))
    return bad

def test_sha():
    """shaconst's tables; sha256, hmac, expand, keys against hashlib, and as many instructions
    whatever they are given."""
    r = Run()
    P = [p for p in range(2, 312) if all(p % d for d in range(2, p))]
    def frac(p, e):                      # floor(frac(p^(1/e)) * 2^32), exactly
        y = 0
        for b in range(40, -1, -1):
            if (y | 1 << b) ** e <= p << 32 * e: y |= 1 << b
        return y & 0xffffffff
    r.call("tnop", dump=(bss("KT"), 256), want=struct.pack("<64I", *[frac(p, 3) for p in P]), name="KT")
    h = [frac(p, 2) for p in P[:8]]
    r.call("tnop", dump=(bss("HT"), 32), want=struct.pack("<8I", *[h[i ^ (not CRYPTO)] for i in range(8)]), name="HT")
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
    ms = [bytes(200), b"\xff" * 200] + [os.urandom(200) for _ in range(6)]      # (zeros, ones, anything)
    return bad + steady([c for m in ms for c in (("sha256", (bytes(32), m, 200), b""), ("hmac", (bytes(32), m, 55), m[64:96]),
                                                  ("keys", (bytes(64),), m[:32]))])

def test_setup():
    """`tables`: the table space divided as k15's start.asm divides it for one processor (the
    formulas in `layout`), all of it zero, nothing around it touched; CNTDIV; `setup` as far
    as the tables; `secrets`: what every key schedule starts with, against hashlib."""
    HS, TSH, BUCKET, PSLOT, TSLOT = (sym(n) for n in ("HS_SHIFT", "TSHARE", "BUCKET", "PSLOT", "TSLOT"))
    CAP = SYM["CAP"][0] // BUCKET if "CAP" in SYM else 1 << 64   # (make CAP=n: buckets at most)
    c, hs = sym("EECERT_LEN"), 12                                # HS_SHIFT, as os.asm finds it (the descriptor's:
    for _ in range(4):                                           # mkimage.py chose it)
        if c + 512 > (1 << hs) - 16: hs += 1
    assert hs == HS and c + 512 <= (1 << hs) - 16, "HS_SHIFT"
    def layout(lo, hi, HS):
        """start.asm's arithmetic (each processor's queue and ring: ours has the queue first)."""
        n = 1 << min(15, ((hi - lo) >> 17).bit_length() - 1)     # bsr, 15 at most
        v = {"HSP": lo, "HSMASK": n - 1, "TMMASK": 4 * n - 1}
        v["OOBASE"] = lo + (n << HS)                             # n handshake buffers
        v["TMF"] = v["OOBASE"] + (n << 11)                       # n places of 2 KiB
        v["TMT"] = v["TMF"] + (4 * n << 7)                       # 4 n SYNs of 128 bytes
        v["TQB"] = v["TMT"] + (4 * n << 2)                       # 4 n dwords
        v["MYRING"] = v["TQB"] + (4 * n << 6)                    # 4 n waiting connections of 64 bytes,
        v["RSTEP"] = (4 * n << 6) + (n + 1 << 11)                # a ring of n frames, 2 KiB in front:
        v["TT"] = v["TQB"] + sym("MAXCPU") * v["RSTEP"]          # for each processor
        rest = hi - v["TT"]
        v["TT+8"] = min(rest >> (TSH + 11), CAP)                 # buckets of BUCKET * TSLOT = 2048 bytes
        v["PT"] = v["TT"] + (v["TT+8"] << 11)
        v["PT+8"] = min((rest - (v["TT+8"] << 11)) // (BUCKET * PSLOT), CAP)
        return v
    def at(name): return sym(name[:-2]) + 8 if name.endswith("+8") else sym(name)
    def fmt(name): return "<I" if name in ("TMMASK", "RSTEP") else "<Q"   # (HSMASK: `tables` writes the zeros behind it too)
    def put(img, v):
        for name, x in v.items(): struct.pack_into(fmt(name), img, at(name), x)
    r, MiB, PAT, cases = Run(), 1 << 20, 0x5a5a5a5aa5a5a5a5, []
    part = lambda run, label, **kw: run.call("tpart", 0, 0, 0, 0, 0, 0, 0, sym(label), **kw)
    frq = r.call("tfrq")
    hsat = sym("DESC") + mkimage.DESC_AT["HS_SHIFT"]             # (the descriptor's, which a longer chain makes larger)
    for hs, label, lo, size in ((HS, "setup", 0x44000000, 2), (HS, "tables", 0x44000000, 64), (HS, "tables", 0x44000000, 256),
                                (HS, "tables", 0x45e00000, 98), (HS, "tables", 0x44200000, 126), (HS, "tables", 0x44000000, 130),
                                (HS, "tables", 0x5f000000, 14), (13, "tables", 0x44000000, 64), (16, "tables", 0x45e00000, 98),
                                (16, "tables", 0x5f000000, 14)):
        hi = lo + size * MiB
        r.call("tfill", lo - 4096, hi + 4096, PAT)               # (the space is not zero before, and for
        if label == "tables": r.call("tfill", BSS, BSS + 0xe0, PAT)  # `tables` alone the variables are not either)
        poke(r, hsat, bytes([hs]))
        calls = [r.call("tdiff", lo, hi, 0),                     # so many qwords are not zero before,
                 part(r, label, s={19: 0x43e00000, 20: lo, 21: hi}, dump=(BSS, 0xe0)),
                 r.call("tdiff", lo, hi, 0),                     # none after,
                 r.call("tdiff", lo - 4096, lo, PAT), r.call("tdiff", hi, hi + 4096, PAT)]  # the rest as it was
        poke(r, hsat, bytes([HS]))
        cases.append((hs, label, lo, hi, calls))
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
    rs = r2.call("tnop", dump=(bss("RS"), 16)) if sym("DRBG") else None
    bad += r2.run(cpu="max")
    def fail(what):
        nonlocal bad
        bad += 1
        print("FAIL setup: " + what)
    PB, TB = BUCKET * PSLOT, BUCKET * TSLOT
    for hs, label, lo, hi, (full, i, none, below, above) in cases:
        t, v, got = "%s %#x..%#x, HS_SHIFT %d: " % (label, lo, hi, hs), layout(lo, hi, hs), r.res[i][2]
        img = bytearray(struct.pack("<Q", PAT if label == "tables" else 0) * (0xe0 // 8))
        v["CNTDIV"] = r.res[frq][0] >> 11
        g = lambda name: struct.unpack_from(fmt(name), got, at(name))[0]
        for name, x in v.items():
            if g(name) != x: fail(t + "%s = %#x, not %#x" % (name, g(name), x))
        put(img, v)                                              # (what else is there stays as it was:
        if label == "tables" and got != img: fail(t + "another variable changed")  # `tables` writes no more)
        n = g("HSMASK") + 1                                      # the parts, one behind the other, in the space:
        edges = [g(x) for x in ("HSP", "OOBASE", "TMF", "TMT", "TQB", "TT", "PT")] + [g("PT") + g("PT+8") * PB]
        sizes = [n << hs, n << 11, 4 * n * 128, 4 * n * 4, sym("MAXCPU") * g("RSTEP"), g("TT+8") * TB]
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
    if rs is not None:                                           # (the first processor's generator: `seed`)
        w = struct.unpack("<2Q", r2.res[rs][2])
        if len(set(w + q)) < 24 or 0 in w: fail("RS is not two more random qwords")
    return bad

def test_aes():
    """sboxinit's table (an image without CRYPTO); the key schedule and the cipher (FIPS-197,
    random keys, round keys of our own); seal and open against AESGCM, what open must refuse,
    and as many instructions whatever they are given."""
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
    if not CRYPTO: r.call("tnop", dump=(bss("SBOX"), 256), want=S, name="SBOX")    # (CRYPTO: it is in `aese`)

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
    if sym("DRBG"):                      # `rand`, a processor's own generator: a draw is the low half of AES(RS)
        st = os.urandom(16)              # under the keys at HKS, and then RS = RS ^ AES(RS)
        r.call("copy", bss("RS"), r.data(st), 16)
        for n in (1, 2, 5):
            want = b""
            for _ in range(n):
                e = cipher(rk, st)
                want, st = want + e[:8], bytes(p ^ q for p, q in zip(st, e))
            r.call("rand", junk, 0, n, dump=(junk, 8 * n), want=want, name="rand %d" % n)
            r.call("tnop", dump=(bss("RS"), 16), want=st, name="RS after rand %d" % n)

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
    calls = []                           # as many instructions whatever the key, the iv and the bytes are
    for i in range(8):                   # (zeros, ones, anything), and whether the tag is the record's or not
        kiv, pt = (bytes([255 * i]) * 44, bytes([255 * i]) * 1000) if i < 2 else (os.urandom(44), os.urandom(1000))
        body = record(kiv, i, pt, 23)[5:]
        if i & 1: body = body[:-1] + bytes([body[-1] ^ 0x80])
        calls += [("seal", (bytes(1100), pt + bytes(32), 1000, i, 23), kiv), ("open", (bytes(1100), body, 1001, i), kiv)]
    return bad + steady(calls)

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
    DRBG = sym("DRBG")                   # (the machine's generator is `hrand` then, and `rand` a processor's own:
    bufs = [r.space(128) for n in range(4)]                      # (each its own zeros: `hrand` adds to what is there)
    rn = [r.call("hrand" if DRBG else "rand", b + 8, 0, n, dump=(b, 8 * n + 16)) for b, n in zip(bufs, (1, 2, 5, 13))]  # test_aes)
    rl = [r.call("tnop", dump=(bss("RLAST"), 8))]
    if DRBG:                             # `seed`: RS = two draws of the machine's; and again with the divisions
        r.call("copy", bss("HKS"), r.data(os.urandom(176)), 176)
        sd = [r.call("seed", dump=(bss("RS"), 16)), r.call("tnop", dump=(bss("RLAST"), 8))]
    for i in range(65):                  # the polling loop's steps: 64 nonces, then the divisions
        r.call("tnop", dump=(bss("POOLN"), 8), want=struct.pack("<2I", 0, 128 * i), name="POOLN, POOLFILL")
        if DRBG and i == 64: sd += [r.call("tnop", dump=(bss("RS"), 16)), r.call("tnop", dump=(bss("RLAST"), 8))]
        r.call("tkeepc" if i % 8 == 0 else "stock", *([0] * 7 + [sym("stock")] if i % 8 == 0 else []),
               s={19: 19, 20: 20, 21: 21, 22: 22, 23: 23})
    if DRBG: sd += [r.call("tnop", dump=(bss("RS"), 16)), r.call("tnop", dump=(bss("RLAST"), 8))]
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
    for i, n, buf in zip(rn, (1, 2, 5, 13), bufs):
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
    if DRBG:
        a, al, b, bl, c, cl = (r.res[i][2] for i in sd)          # after `seed`, before the divisions, after them
        new = lambda rs, rl: rs[8:] == rl and rs[:8] != rs[8:] and 0 not in struct.unpack("<2Q", rs)
        if r.res[sd[0]][0] != bss("RS") + 16 or not new(a, al) or al == le(last, 8):
            bad += 1                     # (RS was zeros: what is added to it is what it is)
            print("FAIL seed", a.hex(), al.hex())
        if bl != al or b == a or not new(bytes(p ^ q for p, q in zip(b, c)), cl) or cl == al:
            bad += 1                     # (64 nonces took nothing of the machine's, and moved RS on;
            print("FAIL stock: RS", a.hex(), b.hex(), c.hex())    # the divisions end with two draws added to RS)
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

def wire(frames, cap=0, lazy=0, block=0x44000000, wait=60, ring=256):
    """`tnic` (test/drv.s) on virtio.s, with QEMU's virtio-net and this process at the other
    end of its wire (a pair of datagram sockets: a datagram is a frame). Every frame of up
    to 1514 bytes must come back with its addresses swapped and its other bytes one higher,
    in order, and nothing else; the notes must have each one's length and sum; MAC must be
    the device's. cap: the most buffers a queue gets (0: `nicinit`'s 256); lazy: see `tnic`.
    The frames wait in a ring of `ring` places (`drain`): one that finds it full is lost, so
    never more than that are under way (as with clients, who wait for their answers).
    Returns failures."""
    mac = bytes.fromhex("525400123456")
    ours, theirs = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    want = [bytes(6) + mac + bytes(2)]          # `tnic` says when the card is ready: what comes before is lost
    want += [f[6:12] + f[:6] + bytes((b + 1) & 255 for b in f[12:]) for f in frames if len(f) <= 1514]
    notes = b"".join(struct.pack("<2I", len(f), sum(f)) for f in frames if len(f) <= 1514)
    r, got = Run(), []
    at = r.space(len(notes))
    poke(r, bss("MYRING"), struct.pack("<Q", block + 0x200000))
    poke(r, bss("HSMASK"), struct.pack("<I", ring - 1))
    kept = r.call("tnic", block, cap, len(want) - 1, at, lazy, dump=(at, len(notes)), want=notes, name="notes")
    r.call("tnop", dump=(bss("MAC"), 6), want=mac, name="MAC")
    r.call("tnop", dump=(bss("TXK"), 1), want=b"\0", name="TXK")
    def during(p):
        ours.setblocking(False)
        sent, good, end = 0, 0, time.time() + wait
        while len(got) < len(want) and time.time() < end:
            go = got and sent < len(frames) and good - (len(got) - 1) < ring - 8
            rd, wr, _ = select.select([ours], [ours] if go else [], [], 0.05)
            try:
                if rd: got.append(ours.recv(4096))
                if wr:
                    ours.send(frames[sent])
                    good += len(frames[sent]) <= 1514
                    sent += 1
            except BlockingIOError: pass
            if p.poll() is not None and not rd: break
        end = time.time() + 0.3                 # nothing more may come
        while time.time() < end and select.select([ours], [], [], 0.05)[0]: got.append(ours.recv(4096))
    bad = r.run(timeout=30, fds=[theirs.fileno()], during=during, qemu=[
        "-global", "virtio-mmio.force-legacy=false", "-netdev", "socket,id=n0,fd=%d" % theirs.fileno(),
        "-device", "virtio-net-device,netdev=n0,mac=" + mac.hex(":")])
    ours.close(); theirs.close()
    if r.res[kept][0]: bad += 1; print("FAIL txbuf, txgo, txkick: %d registers or flags not kept" % r.res[kept][0])
    if got != want:
        bad += 1
        n = next((i for i, (g, w) in enumerate(zip(got, want)) if g != w), min(len(got), len(want)))
        print("FAIL frames: %d back of %d, the first wrong one is %d" % (len(got), len(want), n))
    return bad

def test_virtio():
    """nicinit, drain (with ringn, ringd), txbuf, txgo, txkick: frames of 60, 61, 1000, 1514 bytes; too long ones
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
class Own(bytes):
    """A frame that was not built in the place `txbuf` gave, but lies in memory of its maker's
    own (TSO: for the card to cut): no bytes; .n = how many it has, .at = where it begins."""
def sent(r, i):
    """The frames in the place that call i dumped: [(frame, what lies behind it in its 2 KiB)].
    (One of its maker's own, as test/drv.s's `txgo` notes it: an `Own`.)"""
    out, d = [], r.res[i][2]
    for o in range(0, len(d), 2048):
        n = struct.unpack_from("<Q", d, o)[0]
        if n in (0xeeeeeeeeeeeeeeee, TOLD): break
        if n >> 63:
            f = Own()
            f.n, f.at = n & (1 << 63) - 1, struct.unpack_from("<Q", d, o + 8)[0]
            out.append((f, d[o + 16:o + 2048]))
        else: out.append((d[o + 8:o + 8 + n], d[o + 8 + n:o + 2048]))
    return out

TSO = "TSO" in SYM                       # the image is for a card that cuts frames into segments (os.s)
TOLD = 0x3333333333333333                # test/drv.s, `txkick` in such an image: its mark
def told(r, i):
    """Was the card told (`txkick`) after the last of the frames that call i dumped?"""
    d = r.res[i][2]
    return TOLD in (struct.unpack_from("<Q", d, o)[0] for o in range(0, len(d), 2048))
def card_cuts(vh, f):
    """What a virtio card puts on the wire for the frame f behind the 12 bytes vh (virtio 1.0,
    5.1.6.2; the cutting as Linux does it, tcp_gso_segment): f, if they are zero; if they say
    that it is TCP to be cut and summed: its segments, each with f's headers, its own lengths
    and sequence number, FIN and PSH on the last only, and the sum of all from `start` on put
    `off` bytes behind that, where there was the pseudo header's sum with the whole frame's
    length. None if they say anything else than a frame of ours may."""
    if vh == bytes(12): return [f]
    flags, gso, hlen, size, start, off, nb = struct.unpack("<BBHHHHH", vh)
    v6 = f[12:14] == b"\x86\xdd"
    ipl = 40 if v6 else 20
    if (flags, gso, hlen, start, off, nb) != (1, 4 if v6 else 1, 34 + ipl, 14 + ipl, 16, 0): return None
    if size == 0 or len(f) <= hlen + size: return None
    def add(*w):
        t = sum(w)
        while t >> 16: t = (t & 0xffff) + (t >> 16)
        return t
    words = lambda b: sum(struct.unpack("<%dH" % ((len(b) + 1) // 2), bytes(b) + bytes(len(b) % 2)))
    out, data = [], f[hlen:]
    for o in range(0, len(data), size):
        d, h = data[o:o + size], bytearray(f[:hlen])
        if v6: h[18:20] = struct.pack(">H", 20 + len(d))
        else:
            h[16:18], h[24:26] = struct.pack(">H", 40 + len(d)), bytes(2)
            h[24:26] = struct.pack("<H", inet(h[14:34]))
        h[start + 4:start + 8] = struct.pack(">I", u32(be(h, start + 4, 4) + o))
        if o + size < len(data): h[start + 13] &= 0xf6
        was, now = words(struct.pack(">H", 20 + len(data))), words(struct.pack(">H", 20 + len(d)))
        h[start + off:start + off + 2] = struct.pack("<H", add(struct.unpack_from("<H", h, start + off)[0], 0xffff ^ add(was), now))
        h[start + off:start + off + 2] = struct.pack("<H", 0xffff ^ add(words(h[start:]), words(d)))
        out.append(bytes(h) + d)
    return out
def cut_frames(r, checks, fail, came, good, hl, sizes):
    """seg.s, `.Lbig` (TSO): `segack` as `sendrun` calls it, with bit 16 of w6 set: the bytes
    stay where they are, in memory of the caller's, the headers go in front of them (hl bytes),
    the card's 12 in front of those, and nothing else is written; what the card makes of that
    (`card_cuts`) is the segments `tcp_seg` makes (good(frame, rest, *what it is))."""
    rnd, t = os.urandom, 0
    for mss, n in sizes:
        for flags in (0x10, 0x18, 0x19):
            t += 1
            fr, data, flg, pad = came(), rnd(n), (t & 2) | (0xfd & rnd(1)[0]), 96 + t % 16
            seq, nxt = struct.unpack("<II", rnd(8))
            slot = r.data(rnd(4) + b"\x12\x34" + bytes([flg]) + rnd(1) + struct.pack("<I", nxt) + rnd(116))
            buf = r.data(b"\xa5" * pad + data + b"\xa5" * 32)
            i, j, k = sends(r, "segack", 0x70, buf + pad, n, seq, flags, 0x75, mss | 1 << 16, n=2, s={24: slot})
            g = r.call("tnop", dump=(buf, pad + n + 32), name="a frame for the card to cut")
            def check(j=j, k=k, g=g, fr=fr, data=data, pad=pad, at=buf + pad - hl, t=(mss, n, flags),
                      ends=(seq, nxt - (flg >> 1 & 1), flags, mss)):
                (seq, ack, flags, mss), n, f, m = ends, len(data), sent(r, k), r.res[g][2]
                ok = len(f) == 1 and isinstance(f[0][0], Own) and (f[0][0].n, f[0][0].at) == (hl + n, at) and f[0][1] == b"\xee" * 2032
                ok = ok and told(r, k) and m[:pad - hl - 12] == b"\xa5" * (pad - hl - 12) and m[pad:] == data + b"\xa5" * 32
                segs = card_cuts(m[pad - hl - 12:pad - hl], m[pad - hl:pad + n]) if ok else None
                want = [(fr, seq + o, ack, flags if o + mss >= n else 0x10, data[o:o + mss]) for o in range(0, n, mss)]
                ok = ok and segs is not None and len(segs) == len(want) and all(good(x, b"", *w) for x, w in zip(segs, want))
                ok and kept(r, j, but=(19,)) or fail("a frame for the card to cut: segments of %d, %d bytes, flags %x" % t)
            checks.append(check)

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
    if TSO: cut_frames(r, checks, fail, came, frame, 54, [(216, 217), (216, 432), (216, 0xff00), (536, 1079), (536, 4 * 536),
                                                          (1220, 3661), (1440, 1441), (1440, 45 * 1440), (1440, 0xff00)])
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
    # hsbuf, hsnew: four handshake buffers and the slots that own them (seg.asm, for one processor);
    # with the image's HS_SHIFT, and with 64 KiB (the descriptor's, set as a long chain sets it)
    C_HS, hsat = sym("C_HS"), sym("DESC") + mkimage.DESC_AT["HS_SHIFT"]
    for HS in (sym("HS_SHIFT"), 16):
      poke(r, hsat, bytes([HS]))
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
          t = "%s (HS_SHIFT %d)" % (t, HS)
          i, j = regs(r, "hsbuf", *can, s={24: sl + 128 * k})
          has = c_hs[k] and owner[c_hs[k] - 1] == sl + 128 * k
          checks.append(lambda i=i, j=j, has=has, at=hs + (c_hs[k] - 1 << HS), t=t: (
              bool(r.res[i][1] & C_) != bool(has) and (not has or reg(r, j)[19] == at) and [reg(r, j)[x] for x in range(5)] == can
              and all(reg(r, j)[x] == KEEP[x] for x in (20, 21, 22)) or fail("hsbuf " + t)))
      def hsnew(k, t):
          nonlocal nxt
          t = "%s (HS_SHIFT %d)" % (t, HS)
          i, j = regs(r, "hsnew", *can, s={24: sl + 128 * k})
          for _ in range(16):
              b, nxt = nxt & 3, u32(nxt + 1)
              o = (owner[b] - sl) // 128 if owner[b] else None
              if o is None or c_hs[o] != b + 1 or c_ip[o] == 0: break
          owner[b], c_hs[k] = sl + 128 * k, b + 1
          g = r.call("tnop", dump=(hs + (b << HS), 16), want=struct.pack("<QQ", owner[b], 0), name="hsnew %s: the buffer" % t)
          r.call("tnop", dump=(sl + 128 * k + C_HS, 2), want=struct.pack("<H", b + 1), name="hsnew %s: C_HS" % t)
          r.call("tnop", dump=(bss("HSNEXT"), 4), want=struct.pack("<I", nxt), name="hsnew %s: HSNEXT" % t)
          checks.append(lambda i=i, j=j, at=hs + (b << HS), t=t: (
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
    poke(r, hsat, bytes([sym("HS_SHIFT")]))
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
        i, j, k = sends(r, fn, 0 if TSO and fn == "sendrun" else 0xc0, 0xc1, 0xc2, 0xc3, seq | w32() << 32, n=2, s={24: sl})   # (TSO: x0 = 0: the card cuts nothing)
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

def send_runs(r, checks, fail):
    """`sendrun` where the card cuts frames (TSO; send.asm's `sendrun`, poll.asm's `txbig`): all
    the records the client takes now, as many as a frame holds, whole ones, sealed into the
    next of the processor's buffers as one frame, which the card (`card_cuts`) makes the
    segments of that `sendseg` would have sent one by one; one record, or a card that does not
    cut on the way the frame in hand came: `sendseg`. A buffer is not written before the card
    has sent what it held (the queue's counts are the test's; its "card" sends a frame each
    time it is told: test/drv.s, `tsent`)."""
    import socket
    rnd, w32 = os.urandom, (lambda: struct.unpack("<I", os.urandom(4))[0])
    P_EV, E_SENT, C_KIV, C_FL2 = sym("P_EV"), sym("E_SENT"), sym("C_KIV"), sym("C_FL2")
    F_CLOSED, F_DEFER, F_FIN = sym("F_CLOSED"), sym("F_DEFER"), sym("F_FIN")
    BIGB, BIGS, BIGP, BIGPAY, BIGN = bss("BIGB"), sym("BIGS"), sym("BIGP"), sym("BIGPAY"), bss("BIGN")
    QA, QU, has6 = sym("Q_AVAIL") + 2, sym("Q_USED") + 2, "tcp6" in SYM
    mac, hks, resp = rnd(6), rnd(176), rnd(200000)
    ours = socket.inet_pton(socket.AF_INET6, open(build + "/ip6").read().strip()) if has6 else None
    ra, q = r.data(resp + bytes(16)), r.space(0x1000)        # (of the queue's megabyte, the page with the counts)
    poke(r, bss("MAC"), mac)
    poke(r, bss("VTX"), struct.pack("<Q", q))
    r.call("tpatch", sym("txnow"), sym("tsent"))
    def run(m, txl, rec0, take, closed, tso, v6=False, bign=0, A=0, U=0, T=0):
        """A response of txl bytes in segments of MSS[m], sent up to its record rec0; the client
        takes `take` bytes more. tso: what TSO says. Buffer bign is next; A frames have been queued, U
        of them sent, T were queued when the buffer after the next was given out."""
        txm, hl = MSS[m], 74 if v6 else 54
        txp, txn = txm - 22, (txl + txm - 23) // (txm - 22)
        rs, sr = w32(), (w32(), 2**32 - 2)[rec0 & 1]
        txend, snd = u32(rs + 22 * txn + txl), u32(rs + rec0 * txm)
        flg = rnd(1)[0] & 0xf0 | m << 2 | rnd(1)[0] & F_DEFER | (F_CLOSED if closed else 0)
        b = slot(FLG=flg, RS=rs, SND=snd, SR=sr, FL2=rnd(1)[0] & ~F_FIN)
        sl, ack, buf, nxt = r.data(b), u32(field(b, "NXT") - bool(flg & F_DEFER)), BIGB + (bign << 16), BIGB + ((bign + 1) % BIGS << 16)
        if v6:
            a = rnd(16)
            fr = as_tcp6(frame6(a, ours, 6, tcp6_body(a, ours, w32() & 0xffff, 443, data=rnd(40))), hks)[0]
            poke(r, bss("FR_OFF"), fr[:64])
        else: fr = frame_came(r)
        poke(r, bss("TXM"), struct.pack("<6I", txm, txp, txl, txn, txend, u32(snd + take)))   # (TXM to TXLIM, as os.s has them)
        poke(r, bss("TXBLOB"), struct.pack("<Q", ra))
        poke(r, bss("TSO"), bytes([tso]))
        poke(r, BIGN, struct.pack("<I", bign << 16))
        r.call("tfill", buf, buf + 0x10000, 0xa5a5a5a5a5a5a5a5)
        poke(r, nxt, struct.pack("<H", T))
        poke(r, q + QA, struct.pack("<H", A))
        poke(r, q + QU, struct.pack("<H", U))
        cuts = tso & fr[12] if has6 else tso                 # (x0, as `tcp` makes it: the card cuts what goes this frame's way)
        i, j, k = sends(r, "sendrun", cuts, 0xc1, 0xc2, 0xc3, snd | w32() << 32, n=2, s={24: sl})
        name = "sendrun, TSO %x%s: %d bytes in segments of %d, from record %d, %d more taken, closed %d, BIGN %x, queue %d %d %d" % (
            tso, " over IPv6" if v6 else "", txl, txm, rec0, take, closed, bign, A, U, T)
        n = min(min(take, BIGPAY) // txm * txm, u32(txend - snd))
        many = n > txm and bool(tso & (0x86 if v6 else 0x08) if has6 else tso)
        if not many: n = min(txm, u32(txend - snd))
        recs = [tlsrec(b[C_KIV:C_KIV + 44], sr + rec0 + x, resp[(rec0 + x) * txp:min((rec0 + x + 1) * txp, txl)]) for x in range((n + txm - 1) // txm)]
        data, end, flags, waits = b"".join(recs), u32(snd + n), 0x10, max(0, ((A - U) & 0xffff) - ((A - T) & 0xffff)) if many else 0
        assert len(data) == n and all(len(x) == txm for x in recs[:-1])
        if end == txend: flags = 0x19 if closed else 0x18
        if flags & 1:
            b[C_FL2] |= F_FIN
            end = u32(end + 1)
        b = slot(b, SND=end)
        r.call("tnop", dump=(sl, 128), want=bytes(b), name=name + ": the slot")
        r.call("tnop", dump=(bss("FR_OFF", P_EV), 1), want=bytes([fr[P_EV] | E_SENT]), name=name + ": P_EV")
        r.call("tnop", dump=(BIGN, 4), want=struct.pack("<I", (bign + many) % BIGS << 16), name=name + ": BIGN")
        r.call("tnop", dump=(q + QU, 2), want=struct.pack("<H", (U + waits) & 0xffff), name=name + ": how often the card was waited for")
        g = r.call("tnop", dump=(buf, 0x10000), name="the buffer")
        good = (lambda *a: segment6(mac, ours, *a)) if v6 else (lambda *a: segment(mac, *a))
        def check():
            f, m, at = sent(r, k), r.res[g][2], BIGP - hl
            if not many:
                ok = m == b"\xa5" * 0x10000 and len(f) == 1 and not told(r, k) and good(*f[0], fr, snd, ack, flags, data)
            else:
                ok = len(f) == 1 and isinstance(f[0][0], Own) and (f[0][0].n, f[0][0].at) == (hl + n, buf + at) and f[0][1] == b"\xee" * 2032 and told(r, k)
                ok = ok and m[:at - 12] == struct.pack("<H", A) + b"\xa5" * (at - 14) and m[BIGP:] == data + b"\xa5" * (0x10000 - BIGP - n)
                segs = card_cuts(m[at - 12:at], m[at:BIGP + n]) if ok else None
                want = [(fr, snd + o, ack, flags if o + txm >= n else 0x10, data[o:o + txm]) for o in range(0, n, txm)]
                ok = ok and segs is not None and len(segs) == len(want) and all(good(x, b"", *w) for x, w in zip(segs, want))
            ok and kept(r, j, but=(19,)) or fail(name)
        checks.append(check)
        return many
    on, t = (0xd8 if has6 else 1), 0
    for m, txm in enumerate(MSS):                            # what goes: whole records, as many as are taken, or fit, or are left
        txp, full = txm - 22, sym("BIGPAY") // txm
        for txl, rec0, take, closed in ((5 * txp, 0, 5 * txm, 0), (5 * txp, 0, 5 * txm, 1), (5 * txp, 0, 9 * txm, 1), (5 * txp + 1, 1, 2**31, 0),
                                        (5 * txp - 1, 2, 3 * txm - 1, 1), (9 * txp, 3, 3 * txm - 1, 0), (9 * txp, 3, 2 * txm - 1, 0),
                                        (9 * txp, 7, 2 * txm, 1), (9 * txp + 7, 8, 2 * txm, 1), (9 * txp + 7, 8, txm + 22, 0), (4 * txp, 3, txm, 1),
                                        (4 * txp, 1, 3 * txm - 1, 0), (2 * txp, 0, 2**32 - 1, 0), (txp + 1, 0, 2 * txm, 1), (txp, 0, 2 * txm, 1),
                                        (200000, 0, 0xffff, 0), (200000, 5, 2**30, 0), (200000, 1, full * txm, 1), (200000, 2, full * txm - 1, 0),
                                        ((full + 3) * txp, 3, 2**32 - 1, 1), ((full + 3) * txp - 9, 4, 0x20000, 1)):
            t += 1
            many = run(m, txl, rec0, take, closed, on, bign=(0, 1, BIGS - 1, w32() % BIGS)[t % 4])
            assert many == (min(take // txm, full, (txl + txp - 1) // txp - rec0) > 1 or txl - rec0 * txp > txp and take >= txl + 22 * 9)
            if many and t % 4 == 0: run(m, txl, rec0, take, closed, 0)                      # (a card that does not cut)
    for tso, v6 in [(x, y) for x in (0, 0x08, 0x80, 0xd8) for y in (False, True)] if has6 else [(0, False), (0x01, False)]:
        run(1, 3000, 1, 2**20, 1, tso, v6)                   # the way the frame in hand came, and what the card does there
        run(2, 70000, 3, 2**20, 0, tso, v6)
    for A, U, T in ((0, 0, 0), (5, 5, 5), (5, 5, 0), (9, 5, 5), (9, 8, 5), (9, 8, 8), (9, 7, 9), (9, 2, 9), (300, 44, 290), (2, 0xfffe, 0xffff),
                    (2, 0xfffe, 2), (0xffff, 0xff00, 0xfffe), (0x8005, 0x8000, 5), (5, 0xff06, 0x8005), (7, 7, 8), (7, 5, 8), (7, 5, 0x8007)):
        t += 1                                               # when the buffer is free: the card has sent what was queued by then
        run(t % 4, 3000, 0, 2**20, t & 1, on, has6 and t % 3 == 0, bign=t % BIGS, A=A, U=U, T=T)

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
    if TSO:
        r, checks = Run(), []
        send_runs(r, checks, fail)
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
                  "rx": [bss("RXLEN"), bytearray(4)],            # (in front of FR: P_LEN)
                  "slot": [slot, bytearray(sym("TSLOT"))], "dbg": [bss("DBG"), bytearray(32)]}
        self.hko, self.path = bytes(16), []
    def did(self, what): self.path.append(what)                  # (which way a routine went)
    def at(self, name, off=0):           # a variable or a field: which stretch, where in it
        if name in self.m: return self.m[name][1], off
        if name == "RXLEN": return self.m["rx"][1], off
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
    def check(self, name, which=("b0", "b1", "q", "fr", "rx", "slot", "dbg")):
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
        for look in range(8):            # (eight places from where the hand is: one processor)
            p, hand = hand & self.mask, hand + 1
            self.set("THAND", hand)
            t = self.get("tmt", 4 * p)
            if t and (now - t + (1 << 31)) % (1 << 32) - (1 << 31) >= 512: break
        else: return self.did("none due")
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
        t.check(name, ("b0", "b1", "tmt", "tmf", "fr", "rx"))
        return int.from_bytes(t.hko[12:], "little") & t.mask, bytes(fr)
    for i in range(36):
        noted((54, 74, 120, 121, 200, 60)[i % 6] if i < 24 else 54 + rnd(1) % 67, i // 6 % 4 if i < 24 else rnd(1) % 4,
              rnd(4), "tnote %d" % i)
    t.put("CNTDIV", 1 << 62, n=8)
    for i in range(70):                  # tidle: eight places, with what may be in them
        hand = rnd(4)
        if hand & t.mask > t.mask - 7: hand -= 8
        g = (hand & t.mask) * 4          # (the eight places that `tidle` gets to, or to the end of)
        times = [pick(0, 0, 0, 1, -1, -100, -511, -512, -600, 1 << 31, (1 << 31) + 513, rnd(4)) % M for _ in range(8)]
        if i < 8: times = [0] * 8
        t.put("tmt", struct.pack("<8I", *times), g)
        place = lambda n: struct.pack("<II", n, n | (1 + rnd(1) % 3) << 16) + syn()[:120]   # (as `tnote` makes it)
        t.put("tmf", b"".join(place(54 + rnd(1) % 67) for _ in range(8)), g * 32)
        t.put("THAND", hand)
        t.put("TLAST", pick(0, 7, rnd(4) | 1, rnd(4) | 1))
        r.call("tidle", s={24: rnd(8)}, name="tidle %d" % i)
        t.tidle(0)
        t.check("tidle %d (%s)" % (i, t.path[-1]), ("b0", "b1", "tmt", "tmf", "fr", "rx", "dbg"))
    for i in range(6):                   # and a SYN from `tnote` to `tcp_sums`: as it came
        n = (74, 54, 120, 66, 74, 90)[i]
        p, fr = noted(n, (0, 0, 1, 2, 0, 0)[i], -600 - i, "tnote before tidle %d" % i)
        t.put("THAND", (rnd(4) & ~t.mask | p) - rnd(1) % (p % 8 + 1))
        t.put("tmt", bytes(4 * (p % 8)), 4 * (p & ~7))                       # (nothing before it in its eight)
        t.put("TLAST", 1)
        r.call("tidle", name="tidle after tnote %d" % i)
        t.tidle(0)
        t.check("tidle after tnote %d" % i, ("b0", "b1", "tmt", "tmf", "fr", "rx", "dbg"))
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

# ---- ip6.s, and what conn.s, seg.s and tcp.s do for a frame that came over IPv6 ------------
def prf6_model(hks, addr, ports):
    """conn.s's `prf6` (and `find6`): of the client's 16 bytes, and through the cipher a second
    time with the ports (four bytes, as the frame has them) over the first word."""
    h = aes_rk(hks, addr)
    return aes_rk(hks, bytes(a ^ b for a, b in zip(h, ports + bytes(12))))
def sum6(src, dst, nh, body):
    """The checksum of TCP or ICMPv6 over IPv6's pseudo header: 0 if body has the right one."""
    return inet(src + dst + struct.pack(">IHBB", len(body), 0, 0, nh) + body)
def summed6(src, dst, nh, body, at):
    """body with that checksum at `at`."""
    body = body[:at] + bytes(2) + body[at + 2:]
    return body[:at] + struct.pack("<H", sum6(src, dst, nh, body)) + body[at + 2:]
def frame6(src, dst, nh, body, hop=64, version=6, length=None, mac=None, flow=0):
    """A frame of IPv6 as it comes: to whatever card, from the card `mac`."""
    hdr = struct.pack(">IHBB", version << 28 | flow, len(body) if length is None else length, nh, hop)
    return os.urandom(6) + (mac or os.urandom(6)) + b"\x86\xdd" + hdr + src + dst + body
def tcp6_body(src, dst, sport, dport=443, seq=0, ack=0, fl=0x10, win=0x1000, opt=b"", data=b""):
    """A TCP segment with its checksum over IPv6."""
    t = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 + len(opt) // 4 << 4, fl, win, 0, 0) + opt + data
    return summed6(src, dst, 6, t, 16)
def as_tcp6(f, hks):
    """f, a frame of TCP over IPv6 for us, as `tcp6` and `find` leave it in FR (ip6.asm): the
    segment 20 bytes down, the client's address at 14 to 25 and 30 to 33, at P_IP what stands
    for the client in a slot (32 bits of its hash, never 0), and no second byte of the type
    (T_VAIN in an image with IPv6). P_SEQ and P_ACK are as they came."""
    src, seg = f[22:38], f[54:54 + int.from_bytes(f[18:20], "big")]
    h = prf6_model(hks, src, seg[:4])
    return f[:12] + b"\x86\x00" + src[:12] + bytes([h[12] | 1]) + h[13:16] + src[12:] + seg, h
def segment6(mac, ours, f, rest, fr, seq, ack, flags, data, syn=False):
    """Is f the segment with these numbers, flags and bytes over IPv6, for the sender of fr (a
    frame as `as_tcp6` has it), and nothing written behind it?"""
    if len(f) != 74 + len(data) or rest != b"\xee" * len(rest): return False
    ip, tcp = f[14:54], f[54:]
    ok = f[:14] == fr[6:12] + mac + b"\x86\xdd"
    ok &= ip[:4] == b"\x60\0\0\0" and ip[4:8] == struct.pack(">HBB", len(tcp), 6, 64)
    ok &= ip[8:24] == ours and ip[24:40] == fr[14:26] + fr[30:34]
    ok &= tcp[:4] == fr[36:38] + fr[34:36] and tcp[4:12] == struct.pack(">II", u32(seq), u32(ack))
    ok &= tcp[12] == (5 + (len(data) // 4 if syn else 0)) << 4 and tcp[13] == flags
    ok &= tcp[14:16] == b"\xff\xff" and tcp[18:20] == b"\0\0" and tcp[20:] == data
    return ok and sum6(ip[8:24], ip[24:40], 6, tcp) == 0

def test_ip6():
    """An image with an IPv6 address (make IP6=...). `tcp6`: a frame of TCP over IPv6 for our
    address becomes the frame all of `tcp` knows, and what is not one gets nothing; a SYN gets
    its SYN-ACK over IPv6 (`tcp_seg`: the header, the checksum, 1440 in its option), with the
    cookie of the client's address and ports (`prf6`, `find`), and never notes more than 1,220
    bytes a segment; the ack makes the slot, 1,220 at most also where it says 1440. `nd`: who
    asks for our address gets the advertisement, and nobody else anything. IPv4 as ever."""
    import socket
    env, r, bad, checks = table_env(), Run(), 0, []
    table_setup(r)
    def fail(what):
        nonlocal bad
        bad += 1
        if bad <= 8: print("FAIL ip6: " + what)
    rnd, FR, nbt, TSLOT = os.urandom, bss("FR_OFF"), 2, sym("TSLOT")
    num = lambda n: int.from_bytes(rnd(n), "little")
    hks, mac, ours = rnd(176), rnd(6), socket.inet_pton(socket.AF_INET6, open(build + "/ip6").read().strip())
    poke(r, bss("HKS"), hks)
    poke(r, bss("MAC"), mac)
    poke(r, bss("TT", 8), struct.pack("<Q", nbt))
    r.call("tnop", dump=(ro("IP6"), 16), want=ours, name="IP6")
    synop6 = bytes([2, 4, 1440 >> 8, 1440 & 255, 1, 3, 3, 0])
    r.call("tnop", dump=(ro("SYNOPT") - 8, 8), want=synop6, name="SYNOP6")
    assert sym("T_VAIN") == 13, "an image with IPv6 has T_VAIN where the type's second byte is"
    def came(f, name, tail=b"\xa5" * 24):
        """The frame f has come, and `tcp` has it (behind it in FR: tail, which is not the
        frame's). Returns what to look at afterwards: the registers' call, the frames', and
        FR's with RXLEN behind it."""
        poke(r, FR, f + tail)
        poke(r, bss("RXLEN"), struct.pack("<I", len(f)))
        i, j, k = sends(r, "tcp")
        g = r.call("tcpl", r.data(struct.pack("<7Q", r.fr2, FR, 2048, r.fr2 + 2048, bss("RXLEN"), 4, 0)), name=name)
        return j, k, r.call("tnop", dump=(r.fr2, 2052), name=name + ": FR")
    r.fr2 = r.space(2064)
    def nothing(f, name, tail=b"\xa5" * 24, late=False):
        """f gets no answer, and is left alone but for bytes 20 and 21 (where the checksum is
        summed: `tcp6`); RXLEN too. (late: it is `tcp` that drops it, as `tcp6` left it.)"""
        j, k, g = came(f, name, tail)
        checks.append(lambda: (lambda fr: sent(r, k) == [] and kept(r, j) and (late or fr[:20] + fr[22:len(f) + 24] == f[:20] + f[22:] + tail
                               and fr[2048:] == struct.pack("<I", len(f))))(r.res[g][2]) or fail(name))
    def syn(src, sport, mss, shift=None, dst=ours, port=443, **kw):
        """A SYN over IPv6 that says it takes mss bytes a segment, and its sequence number."""
        isn = num(4)
        opt = bytes([2, 4, mss >> 8, mss & 255]) + (bytes([1, 3, 3, shift]) if shift is not None else b"")
        return frame6(src, dst, 6, tcp6_body(src, dst, sport, port, isn, 0, 2, 0xffff, opt), **kw), isn
    def cookie(h, isn, size, shift):
        return u32(((struct.unpack_from("<I", h, 8)[0] ^ isn << 14) & 0xffffffc0) + size + 4 * min(shift or 0, 14))
    # tcp6: a SYN, as it lies in FR afterwards, and the SYN-ACK it gets
    clients = []
    for mss, size, shift in ((1440, 2, 7), (1460, 2, None), (9000, 2, 14), (1220, 2, 0), (1219, 1, 3), (536, 1, None), (535, 0, 1)):
        src, sport = rnd(16) if mss != 1220 else rnd(8) + bytes(4) + rnd(4), num(2) | 1024   # (one with zeros where P_IP is at first)
        f, isn = syn(src, sport, mss, shift)
        j, k, g = came(f, "SYN %d" % mss)
        fr, h = as_tcp6(f, hks)
        ck = cookie(h, isn, size, shift)
        was = fr[:38] + struct.pack("<II", isn, 0) + fr[46:] + f[len(fr):] + b"\xa5" * 24
        checks.append(lambda j=j, k=k, g=g, fr=fr, was=was, a=(ck, isn + 1, 0x12, synop6[:8 if shift else 4], True), t=(mss, len(f)): (
            r.res[g][2][:len(was)] == was and r.res[g][2][2048:] == struct.pack("<I", t[1] - 20)
            or fail("tcp6: FR after a SYN of %d (%d bytes)" % t),
            len(sent(r, k)) == 1 and segment6(mac, ours, *sent(r, k)[0], fr, *a) and kept(r, j)
            or fail("the SYN-ACK for a SYN of %d: %s" % (t[0], [f.hex() for f, _ in sent(r, k)]))))
        clients.append((src, sport, isn, ck, size, shift, fr, h))
    # ... and what is not TCP over IPv6 for our address, all of it, its checksum right: nothing
    src, sport = rnd(16), num(2) | 1024
    body = tcp6_body(src, ours, sport, 443, num(4), 0, 2, 0xffff, bytes([2, 4, 5, 160]))
    flip = lambda b, at, bit=1: b[:at] + bytes([b[at] ^ bit]) + b[at + 1:]
    for name, f in [("version %d" % v, frame6(src, ours, 6, body, version=v)) for v in (0, 4, 7, 14)] + \
                   [("behind another header (hop by hop)", frame6(src, ours, 0, bytes([6, 0, 1, 4, 0, 0, 0, 0]) + body)),
                    ("a fragment", frame6(src, ours, 44, bytes([6, 0, 0, 0]) + rnd(4) + body)),
                    ("UDP", frame6(src, ours, 17, body)), ("ICMPv6's number, TCP's bytes", frame6(src, ours, 58, body, hop=255)),
                    ("a wrong checksum", frame6(src, ours, 6, flip(body, 16))),
                    ("a wrong byte", frame6(src, ours, 6, flip(body, 23, 0x80))),
                    ("a length that is more than came", frame6(src, ours, 6, body, length=len(body) + 1)),
                    ("a length of 65535", frame6(src, ours, 6, body, length=65535)),
                    ("cut short", frame6(src, ours, 6, body)[:-1]),
                    ] + \
                   [("for another address (byte %d)" % at, frame6(src, flip(ours, at, 1 << at % 8), 6,
                     tcp6_body(src, flip(ours, at, 1 << at % 8), sport, 443, 1, 0, 2, 0xffff))) for at in range(16)]:
        nothing(f, "tcp6: " + name)
    f = frame6(src, ours, 6, body)                               # (what lies behind a frame is not the frame's)
    for n in (1, 4, 20, 24): nothing(f[:-n], "tcp6: cut short by %d, the rest behind it" % n, f[-n:] + rnd(24 - n))
    hdr = struct.pack(">HHIIBBHHH", sport, 443, 1, 0, 0x50, 2, 0xffff, 0, 0)
    for n in (0, 4, 16, 19):                                     # (less than TCP's header, its sum right: what would be
        t = hdr[:n]                                              # taken for a header is the frame before: `.Lsums` asks)
        a = src[:14] + struct.pack("<H", inet(src[:14] + bytes(2) + ours + struct.pack(">IHBB", n, 0, 0, 6) + t))
        assert sum6(a, ours, 6, t) == 0
        nothing(frame6(a, ours, 6, t), "%d bytes of TCP" % n, hdr[n:] + rnd(24), late=True)
    f = frame6(src, ours, 6, body) + rnd(7)                      # (bytes behind it, as a card may leave them, do not count)
    j, k, g = came(f, "SYN with a tail")
    checks.append(lambda k=k, fr=as_tcp6(f, hks)[0]: len(sent(r, k)) == 1 and sent(r, k)[0][0][54:58] == fr[36:38] + fr[34:36]
                  and sent(r, k)[0][0][67] == 0x12 or fail("tcp6: a SYN with bytes behind it"))
    # The ack that follows a SYN-ACK makes the slot: whose it is (32 bits of the hash, the port),
    # and 1,220 bytes a segment at most, also for a client whose ack says the SYN-ACK noted more
    tt = lambda: r.call("tnop", dump=(env["TT"], nbt * 16 * TSLOT), name="the table")
    def slots(g, h):
        """The slots of the hash's two buckets, as call g dumped the table."""
        w, t = struct.unpack("<II", h[:8]), r.res[g][2]
        at = sorted({((a << 32 | b) * nbt >> 64) * 16 * TSLOT for a, b in (w, w[::-1])})
        return [t[o:o + TSLOT] for b in at for o in range(b, b + 16 * TSLOT, TSLOT)]
    C = lambda b, n, k: struct.unpack_from(k, b, sym(n))[0]
    for n, (src, sport, isn, ck, size, shift, fr, h) in enumerate(clients):
        says = (ck | 3) if n & 1 else ck                          # (every second one: "1440 was noted")
        f = frame6(src, ours, 6, tcp6_body(src, ours, sport, 443, isn + 1, says + 1, 0x10, 0x200))
        j, k, _ = came(f, "the ack %d" % n)
        g, me = tt(), bytes([h[12] | 1]) + h[13:16] + struct.pack(">H", sport)
        want = (min(says & 3, 2) << 2, min(shift or 0, 14) << 4, u32(isn + 1), u32(says + 1), u32(says + 1))
        checks.append(lambda j=j, k=k, g=g, h=h, me=me, want=want, n=n: (lambda mine: sent(r, k) == [] and len(mine) == 1 and (
            C(mine[0], "C_FLG", "B") & 0x0c, C(mine[0], "C_FL2", "B") & 0xf0, C(mine[0], "C_NXT", "<I"), C(mine[0], "C_SND", "<I"),
            C(mine[0], "C_ACK", "<I")) == want and kept(r, j) or fail("the slot of client %d: %s, want %s" % (n, [m[:40].hex() for m in mine], want))
            )([b for b in slots(g, h) if b[:6] == me]))
    # prf6: the hash of a frame as it came. find: the same of the frame as `tcp6` leaves it, in
    # HKO; P_IP; the client's slot, and none for a client that differs in one bit of its address
    # (wherever in its three pieces) or of its port
    keep, out = r.space(48), r.space(16)
    for n, (src, sport, isn, ck, size, shift, fr, h) in enumerate(clients):
        f = frame6(src, ours, 6, tcp6_body(src, ours, sport) + rnd(n))
        r.call("tv0", 0, r.data(f), 0, 0, 0, 0, out, sym("prf6"), dump=(out, 16), want=h, name="prf6 %d" % n)
        known = fr[:26] + rnd(4) + fr[30:64]                     # (P_IP: whatever it was, `find` says)
        for name, x, hit in (("its client", known, True), ("another address", flip(known, (14, 21, 22, 25, 30, 33, 17)[n], 1 << n), False),
                             ("another port", flip(known, 34 + n % 2, 0x10), False)):
            poke(r, FR, x)
            x24 = num(8)
            i = r.call("tcon", 1, 2, 3, 4, 5, 0, keep, sym("find"), s={24: x24}, dump=(keep, 48), name="find")
            a, b, g = r.call("tnop", dump=(FR, 64)), r.call("tnop", dump=(bss("HKO"), 16)), tt()
            hx = prf6_model(hks, x[14:26] + x[30:34], x[34:38])
            def look(i=i, a=a, b=b, g=g, x=x, hx=hx, hit=hit, t=(name, n)):
                got, me = struct.unpack("<6Q", r.res[i][2]), bytes([hx[12] | 1]) + hx[13:16]
                at = [o for o in range(0, nbt * 16 * TSLOT, TSLOT) if r.res[g][2][o:o + 6] == me + x[34:36]]
                ok = r.res[a][2][:len(x)] == x[:26] + me + x[30:] and r.res[b][2] == hx and got[:4] == (1, 2, 3, 4)
                ok &= (r.res[i][1] & CFL == 0 and got[5] == env["TT"] + at[0]) if hit else (r.res[i][1] & CFL != 0 and at == [])
                ok or fail("find for %s (%d)" % t)
            checks.append(look)
    # tcp_seg, tcp_send: the frame that goes back over IPv6, field by field, and its checksum
    def came6(a=None):
        """A frame of TCP over IPv6 that came (from a), as it is in FR (its first 64 bytes)."""
        a = a or rnd(16)
        fr = as_tcp6(frame6(a, ours, 6, tcp6_body(a, ours, num(2), 443, data=rnd(40))), hks)[0]
        poke(r, FR, fr[:64])
        return fr
    hi = lambda x: x | num(4) << 32
    for n, flags in [(n, f) for n in (0, 1, 2, 3, 5, 7, 8, 9, 13, 100, 536, 1219, 1220) for f in (0x10, 0x18, 0x19)] + \
                    [(0, 0x04), (0, 0x14), (0, 0x11), (4, 0x12), (8, 0x12)]:
        fr, data = came6(), synop6[:n] if flags & 2 else rnd(n)    # (a SYN-ACK: given SYNOPT, it says 1440)
        seq, ack = num(4), num(4)
        at = ro("SYNOPT") if flags & 2 else r.data(data + rnd(8))
        i, j, k = sends(r, "tcp_seg", ack, at, n, hi(seq), hi(flags), s={24: 0x24})
        checks.append(lambda j=j, k=k, a=(fr, seq, ack, flags, data, flags & 2 != 0), t=(n, flags): (
            len(sent(r, k)) == 1 and segment6(mac, ours, *sent(r, k)[0], *a) and kept(r, j, but=(19,))
            or fail("tcp_seg over IPv6: %d bytes, flags %x" % t)))
    for a in (b"\xff" * 16, rnd(8) + b"\xff" * 8, b"\xff" * 8 + rnd(8), bytes(15) + b"\1"):   # (every carry of the sum)
        for n in (0, 1220):
            fr, data, seq, ack = came6(a), b"\xff" * n, num(4), num(4)
            i, j, k = sends(r, "tcp_seg", ack, r.data(data + rnd(8)), n, hi(seq), hi(0x18), s={24: 0x24})
            checks.append(lambda j=j, k=k, a=(fr, seq, ack, 0x18, data), t=(n, a.hex()): (
                len(sent(r, k)) == 1 and segment6(mac, ours, *sent(r, k)[0], *a) and kept(r, j, but=(19,))
                or fail("tcp_seg over IPv6: %d bytes to %s" % t)))
    for m, mss in enumerate((216, 536, 1220)):
        for n in (0, 1, mss - 1, mss, mss + 1, 2 * mss, 2 * mss + 7, 3 * mss + 1):
            for flags, defer in ((0x10, 0), (0x18, 2), (0x11, 2), (0x19, 0)):
                fr, data, flg = came6(), rnd(n), m << 2 | defer | (0xe1 & rnd(1)[0])
                seq, nxt = num(4), num(4)
                slot = r.data(rnd(4) + b"\x12\x34" + bytes([flg]) + rnd(1) + struct.pack("<I", nxt) + rnd(116))
                i, j, k = sends(r, "tcp_send", 0x70, r.data(data), n, hi(seq), flags, s={24: slot})
                if flags & 1 or n: flg = flg & ~2 | (2 if n > mss and not flags & 1 else 0)   # (seg.asm, `tcp_send`)
                ack, cut = nxt - (flg >> 1 & 1), [data[o:o + mss] for o in range(0, max(n, 1), mss)]
                want = [(fr, seq + o * mss, ack, flags if o == len(cut) - 1 else 0x10, c) for o, c in enumerate(cut)]
                checks.append(lambda j=j, k=k, want=want, t=(mss, n, flags, defer): (
                    len(sent(r, k)) == len(want) and all(segment6(mac, ours, *f, *w) for f, w in zip(sent(r, k), want))
                    and kept(r, j, but=(19,)) or fail("tcp_send over IPv6: mss %d, %d bytes, flags %x, F_DEFER %d" % t)))
    if TSO: cut_frames(r, checks, fail, came6, (lambda *a: segment6(mac, ours, *a)), 74,
                       [(216, 217), (216, 0xff00), (536, 1079), (1220, 2440), (1220, 3661), (1220, 53 * 1220), (1220, 0xff00)])
    # nd: who has our address? The advertisement, byte for byte (RFC 4861), and nothing of the
    # question in it but its sender's addresses; whoever asks otherwise, or something else: nothing
    def ns(target=ours, src=None, dst=None, typ=135, code=0, opt=True, cut=None, wrong=False, **kw):
        src, card = rnd(16) if src is None else src, rnd(6)
        dst = dst or bytes.fromhex("ff0200000000000000000001ff") + target[13:]
        body = (struct.pack(">BBHI", typ, code, 0, num(4)) + target + (b"\x01\x01" + card if opt else b""))[:cut]
        body = summed6(src, dst, 58, body, 2)
        return frame6(src, dst, 58, flip(body, 9) if wrong else body, **{"hop": 255, "mac": card, **kw})
    adv = lambda f: f[6:12] + mac + b"\x86\xdd\x60\0\0\0\0\x20\x3a\xff" + ours + f[22:38] + summed6(
        ours, f[22:38], 58, b"\x88\0\0\0\x60\0\0\0" + ours + b"\x02\x01" + mac, 2)
    for name, f in (("asked of all that end as we do", ns()), ("asked at our own address", ns(dst=ours)),
                    ("without the asker's card", ns(opt=False)), ("with a flow label", ns(flow=0xabcdef)),
                    ("from a link's own address", ns(src=bytes.fromhex("fe80") + bytes(6) + rnd(8))),
                    ("with more behind it", ns() + rnd(9))):
        j, k, g = came(f, "nd")
        checks.append(lambda j=j, k=k, g=g, f=f, name=name: (
            sent(r, k)[:1] == [(adv(f), b"\xee" * (2040 - 86))] and len(sent(r, k)) == 1 and kept(r, j)
            and r.res[g][2][:20] + r.res[g][2][22:len(f)] == f[:20] + f[22:] and r.res[g][2][2048:] == struct.pack("<I", len(f))
            or fail("nd: %s: %s" % (name, [x.hex() for x, _ in sent(r, k)]))))
    for name, f in [("one that has passed a router (%d hops left)" % hop, ns(hop=hop)) for hop in (254, 64, 1, 0)] + \
                   [("a question for another address (byte %d)" % at, ns(flip(ours, at, 0x80 >> at % 8))) for at in range(16)] + \
                   [("a wrong checksum", ns(wrong=True)), ("one cut short (23 bytes)", ns(cut=23)), ("one cut short (8 bytes)", ns(cut=8)),
                    ("one that says more than came", ns(length=33)), ("one from nobody", ns(src=bytes(16))),
                    ("an echo request", ns(typ=128)), ("a router's advertisement", ns(typ=134)), ("an advertisement", ns(typ=136)),
                    ("a solicitation of another code", ns(code=1)), ("a router's question", ns(typ=133)),
                    ("version 4", ns(version=4))]:
        nothing(f, "nd: " + name)
    nothing(ns(cut=23), "nd: one cut short, our address's last byte behind it", ours[15:] + rnd(23))
    f = ns()
    for n in (1, 8, 9): nothing(f[:-n], "nd: cut short by %d, the rest behind it" % n, f[-n:] + rnd(24 - n))
    # IPv4 in the same image, as ever: 1440 where the client takes it, noted and kept; the window's shift
    our4, c4 = socket.inet_aton(open(build + "/ip").read().strip() or "10.0.2.15"), rnd(3) + b"\x07"
    def frame4(sport, seq, ack, fl, opt=b""):
        t = struct.pack(">HHIIBBHHH", sport, 443, seq, ack, 5 + len(opt) // 4 << 4, fl, 0xffff, 0, 0) + opt
        t = t[:16] + struct.pack("<H", inet(c4 + our4 + struct.pack(">HH", 6, len(t)) + t)) + t[18:]
        return rnd(12) + b"\x08\x00" + struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(t), num(2), 0x4000, 64, 6, num(2)) + c4 + our4 + t
    isn, sport = num(4), num(2) | 1024
    f = frame4(sport, isn, 0, 2, bytes([2, 4, 1460 >> 8, 1460 & 255, 1, 3, 3, 9]))
    h = prf_model(hks, f)
    ck = cookie(h, isn, 3, 9)
    j, k, _ = came(f, "SYN over IPv4")
    checks.append(lambda j=j, k=k, f=f, a=(ck, isn + 1, 0x12, bytes([2, 4, 1460 >> 8, 1460 & 255, 1, 3, 3, 0]), True): (
        len(sent(r, k)) == 1 and segment(mac, *sent(r, k)[0], f, *a) and kept(r, j) or fail("the SYN-ACK over IPv4")))
    j, k, _ = came(frame4(sport, isn + 1, ck + 1, 0x10), "the ack over IPv4")
    g = tt()
    checks.append(lambda k=k, g=g, h=h, me=c4 + struct.pack(">H", sport), want=(12, 0x90, u32(isn + 1), u32(ck + 1)): (
        lambda mine: sent(r, k) == [] and len(mine) == 1 and (C(mine[0], "C_FLG", "B") & 0x0c, C(mine[0], "C_FL2", "B") & 0xf0,
                                                             C(mine[0], "C_NXT", "<I"), C(mine[0], "C_SND", "<I")) == want
        or fail("the slot of the IPv4 client: %s" % [m[:40].hex() for m in mine]))([b for b in slots(g, h) if b[:6] == me]))
    bad += r.run()
    for c in checks: c()
    return bad
test_ip6.need = "tcp6"

# ---- dhcp.s ---------------------------------------------------------------------------------
SH = 0x41200000                          # test/drv.s: x26, what the processors share
DHS = ("MYIP", "DHA", "DHB", "DHT")      # the client's dwords there, and DHX behind them
COOKIE = bytes([99, 130, 83, 99])
def dh_ours(mac, st, kind, addr=None, server=None):
    """The 342 bytes `dhsend` is to send in state st: DISCOVER (1) or REQUEST (3), from our
    address if we have one; a REQUEST for an offered address names its server and it."""
    my = struct.pack("<I", st["MYIP"])
    ip = bytearray(b"\x45\0" + struct.pack(">H", 328) + bytes(4) + b"\x40\x11\0\0" + my + b"\xff" * 4)
    ip[10:12] = struct.pack("<H", inet(ip))
    opts = bytes([53, 1, kind]) + (bytes([54, 4]) + server + bytes([50, 4]) + addr if addr else b"") + b"\xff"
    b = bytes([1, 1, 6, 0]) + st["DHX"] + my + bytes(12) + mac + bytes(10 + 192) + COOKIE + opts
    return b"\xff" * 6 + mac + b"\x08\x00" + bytes(ip) + struct.pack(">HHHH", 68, 67, 308, 0) + b.ljust(300, b"\0")
def dh_said(st, kind, addr, lease=3600, *, xid=None, opts=None, sport=67, dport=68, sum="right", cut=None,
            to=b"\xff" * 4, sid=bytes([10, 0, 2, 2]), ver=0x45, frag=0, proto=17, total=None):
    """A server's message (as k15's tools/dhcpd.py makes it): of `kind`, about `addr` (four
    bytes), answering the question st asks. opts: the options, in place of the usual. sum:
    "right", "none", "wrong". cut: the BOOTP message ends after so many bytes. total: what
    the IP header says its length is, in place of what it is."""
    if opts is None:
        opts = bytes([53, 1, kind, 54, 4]) + sid + bytes([51, 4]) + struct.pack(">I", lease) \
            + bytes([1, 4, 255, 255, 255, 0, 3, 4]) + sid + b"\xff"
    b = bytes([2, 1, 6, 0]) + (xid or st["DHX"][:4]) + bytes(8) + addr + sid + bytes(4) + os.urandom(6) \
        + bytes(10 + 192) + COOKIE + opts
    b = b.ljust(300, b"\0") if cut is None else b[:cut]
    u = struct.pack(">HHHH", sport, dport, 8 + len(b), 0) + b
    if sum != "none":
        c = inet(sid + to + struct.pack(">HH", 17, len(u)) + u) or 0xffff
        u = u[:6] + struct.pack("<H", c ^ (sum == "wrong")) + u[8:]
    h = struct.pack(">BBHHHBBH", ver, 0, 20 + len(u) if total is None else total, 0, frag, 64, proto, 0) + sid + to
    return os.urandom(12) + b"\x08\x00" + h[:10] + struct.pack("<H", inet(h)) + h[12:] + u
def dh_reads(fr, end):
    """What `dhcp` takes of the options of the message in FR (fr: what is there, the message
    and what lies behind it) that ends at `end`: {number: four bytes} (tools/dhcptest.py)."""
    val, b, p = {51: b"\xff" * 4, 53: bytes(4), 54: bytes(4)}, fr[:end] + bytes(4), 282
    while p + 2 <= end and b[p] != 255:
        if b[p] == 0: p += 1; continue
        t, p = b[p], p + 2
        if p + b[p - 1] > end: break
        if t in val: val[t] = b[p:p + 4]
        p += b[p - 1]
    return val
def dh_model(st, fr, n, now):
    """dhcp.asm's rules: what `tcp` is to make of the n bytes in FR (fr: all that lies there)
    in state st, if the clock says `now`: (the state after, None or the (address, server) of
    the REQUEST we send). UDP over IPv4 and whole, to whatever address; its checksum right
    or left out; from port 67 to port 68; the number of our question; and we are asking."""
    st, total = dict(st), be(fr, 16)
    if fr[12:15] != b"\x08\x00\x45" or fr[20] & 0x3f or fr[21] or fr[23] != 17: return st, None
    if total + 14 > n or total < 40: return st, None
    end = 14 + total
    if fr[40:42] != b"\0\0" and inet(fr[26:34] + struct.pack(">HH", 17, total - 20) + fr[34:end]): return st, None
    if fr[34:38] != b"\0\x43\0\x44" or fr[46:50] != st["DHX"][:4] or not st["DHB"]: return st, None
    fr = fr[:end] + bytes(4) + fr[end + 4:]
    val = dh_reads(fr, end)
    kind, y, lease = val[53][0], int.from_bytes(fr[58:62], "little"), be(val[51], 0, 4)
    if kind == 6: y = lease = 0                  # no: no address, and anew in a second
    elif not y: return st, None                  # (one that names no address says nothing)
    elif kind == 2:                              # an offer: our first, and we have no address?
        if st["MYIP"] or st["DHA"]: return st, None
        st["DHA"] = y
        return st, (fr[58:62], val[54])
    elif kind != 5 or y != st["DHA"]: return st, None   # yes, to what we asked for
    st.update(MYIP=y, DHB=0, DHT=u32(now + (min(lease, sym("DHMAX")) << 10) + 2048))
    return st, None
def dh_asks(st, now):
    """dhask's: the state after (its DHX: what stands behind the question's number), and
    which message goes out (None: it is not time)."""
    st = dict(st)
    if u32(now - st["DHT"]) >> 31: return st, None
    st["DHB"] = min(st["DHB"] + 1, 7)
    st.update(DHT=u32(now + (2048 << st["DHB"])), DHA=st["MYIP"], DHX=struct.pack("<I", 256 << st["DHB"]))
    return st, 3 if st["MYIP"] else 1
def dh_cases(came, state, rnd, A, A2, ip4):
    """test_dhcp's frames: what a server says, right and wrong (`came` puts each in FR)."""
    sid, lease = bytes([10, 0, 2, 2]), lambda n: bytes([51, 4]) + struct.pack(">I", n)
    for kind in (2, 5, 6):                       # each rule, kept and broken: an offer; yes; no
        new = lambda: state(DHA=ip4(A) if kind == 5 else 0, MYIP=ip4(A2) if kind == 6 else 0)
        for name, k in (("right", {}), ("no checksum", dict(sum="none")), ("to the address", dict(to=A)),
                        ("to another", dict(to=os.urandom(4))), ("DF set", dict(frag=0x4000)),
                        ("wrong checksum", dict(sum="wrong")), ("another number", dict(xid=os.urandom(4))),
                        ("from port 1067", dict(sport=1067)), ("to port 1068", dict(dport=1068)),
                        ("from port 68 to 67", dict(sport=68, dport=67)), ("not UDP", dict(proto=6)),
                        ("IP options", dict(ver=0x46)), ("a fragment", dict(frag=0x2000)),
                        ("a later fragment", dict(frag=1)), ("longer than its frame", dict(total=329)),
                        ("of 39 bytes", dict(total=39)), ("of no bytes", dict(total=0))):
            st = new()
            came("%d %s" % (kind, name), dh_said(st, kind, A, **k), st)
        st = new(); st["DHB"] = 0
        came("%d, not asking" % kind, dh_said(st, kind, A), st)
        st = new()
        came("%d, the frame cut short" % kind, dh_said(st, kind, A), st, n=341)
        st = new()
        came("%d, the number of the question before" % kind, dh_said(state(), kind, A), st)
    for name, k in (("we have an address", dict(MYIP=ip4(A2))), ("we have asked for one", dict(DHA=ip4(A2))),
                    ("we have asked for it", dict(DHA=ip4(A))), ("for the seventh time", dict(DHB=7))):
        st = state(**k)                          # an offer: only the first, and only without an address
        came("an offer, " + name, dh_said(st, 2, A), st)
    for name, addr, k in (("to another address", A2, {}), ("to none", bytes(4), {}), ("to none, none asked for", bytes(4), dict(DHA=0)),
                          ("when none was asked for", A, dict(DHA=0)), ("to keep ours", A, dict(MYIP=ip4(A))),
                          ("to another than ours", A2, dict(MYIP=ip4(A)))):
        st = state(**{"DHA": ip4(A), **k})       # yes: only to what we asked for
        came("yes, " + name, dh_said(st, 5, addr), st)
    for n in (0, 1, 2, 6, 3600, (1 << 20) - 1, 1 << 20, (1 << 20) + 1, 1 << 24, 0x7fffffff, 0x80000000, 0xffffffff, None):
        st = state(DHA=ip4(A), MYIP=rnd.choice([0, ip4(A)]))     # for how long (None: not said)
        came("yes, for %s s" % n, dh_said(st, 5, A, opts=bytes([53, 1, 5]) + (lease(n) if n is not None else b"") + b"\xff"), st)
    for name, addr, k in (("with an address", A2, dict(MYIP=ip4(A), DHA=ip4(A))), ("with none", bytes(4), dict(DHA=ip4(A))),
                          ("with nothing asked for", A, {})):
        st = state(**k)                          # no: whatever address it names
        came("no, " + name, dh_said(st, 6, addr), st)
    for kind in (0, 1, 3, 4, 7, 8, 133, 255):    # other messages say nothing
        st = state(DHA=ip4(A))
        came("message %d" % kind, dh_said(st, kind, A), st)
    y, o = bytes([53, 1, 5]), bytes([54, 4]) + sid
    for name, k in (("ends before its options", dict(cut=236)), ("ends with the cookie", dict(cut=240)),
                    ("ends inside the first option", dict(cut=242)), ("ends with the first option", dict(cut=243)),
                    ("ends inside the lease", dict(opts=y + lease(6)[:4], cut=247)),
                    ("ends with an option's number", dict(opts=y + bytes([51]), cut=244)),
                    ("ends with an option of no length", dict(opts=lease(6) + bytes([53, 0]), cut=248)),
                    ("ends with an empty option", dict(opts=y + bytes([51, 0]), cut=245)),
                    ("ends with padding", dict(opts=y + bytes(3), cut=246)),
                    ("an option longer than the message", dict(opts=bytes([53, 200, 5]))),
                    ("the lease longer than the message", dict(opts=y + bytes([51, 60, 0, 0, 0, 6]))),
                    ("no kind of message", dict(opts=o + lease(3600) + b"\xff")),
                    ("what is behind the end", dict(opts=bytes(20) + b"\xff" + y)),
                    ("what is behind an end with a length", dict(opts=b"\xff\0" + y + lease(6) + b"\xff")),
                    ("padding first", dict(opts=bytes(20) + y + lease(6) + b"\xff")),
                    ("said twice", dict(opts=bytes([53, 1, 2]) + lease(9) + y + lease(6) + b"\xff")),
                    ("a kind of two bytes", dict(opts=bytes([53, 2, 5, 9]) + lease(6) + b"\xff")),
                    ("a lease of two bytes", dict(opts=y + bytes([51, 2, 0, 1, 255]))),
                    ("options 50 and 55", dict(opts=bytes([50, 4]) + A2 + bytes([55, 4, 5, 5, 5, 5]) + y + b"\xff")),
                    ("no end", dict(opts=y + lease(6), cut=249))):
        st = state(DHA=ip4(A))                   # the options, as far as the message goes
        came("yes, " + name, dh_said(st, 5, A, **k), st)
    them, none = os.urandom(6), bytes(4)         # While we have no address, nothing is for us:
    arp = b"\xff" * 6 + them + bytes([8, 6, 0, 1, 8, 0, 6, 4, 0, 1]) + them + sid + bytes(6) + none
    for name, k in (("we have none", {}), ("we ask for one", dict(DHA=ip4(A)))):
        came("ARP for 0.0.0.0, " + name, arp + bytes(18), state(**k), behind=b"")
        for port in (443, 80):                   # (a SYN, its checksum right)
            t = struct.pack(">HHIIBBHHH", 40000, port, 7, 0, 0x50, 2, 0x1000, 0, 0)
            t = t[:16] + struct.pack("<H", inet(sid + none + struct.pack(">HH", 6, 20) + t)) + t[18:]
            h = struct.pack(">BBHHHBBH", 0x45, 0, 40, 0, 0, 64, 6, 0) + sid + none
            came("a SYN for 0.0.0.0:%d, %s" % (port, name), them + them + b"\x08\x00" + h + t + bytes(6), state(**k), behind=b"")
    for i in range(400):                        # and answers damaged at random (tools/dhcptest.py)
        st = state(DHA=rnd.choice([0, ip4(A), ip4(A2)]), MYIP=rnd.choice([0, 0, ip4(A)]), DHB=rnd.choice([0, 1, 1, 1, 7]))
        f = bytearray(dh_said(st, rnd.choice([2, 2, 5, 5, 6, 0, 7]), rnd.choice([A, A, A2, bytes(4)]),
                              rnd.choice([1, 2, 3, 1 << 30]), sum=rnd.choice(["none", "right"])))
        how = rnd.randrange(7)
        if how == 0:                             # bytes of the options changed
            for _ in range(rnd.randrange(1, 6)): f[rnd.randrange(282, len(f))] = rnd.randrange(256)
        elif how == 1: f[283 + rnd.choice([0, 3, 9, 15])] = rnd.randrange(256)   # an option's length
        elif how == 2: del f[rnd.randrange(42, len(f)):]                         # cut short
        elif how == 3: f[285:] = bytes(rnd.randrange(256) for _ in range(rnd.randrange(0, 80)))
        elif how == 4:                           # an option at the very end, or half of one
            del f[rnd.randrange(285, 300):]
            f += bytes([rnd.choice([51, 53, 54, 255, 0, 7])] + [rnd.randrange(256) for _ in range(rnd.randrange(0, 5))])
        elif how == 5: f[rnd.randrange(12, len(f))] ^= 1 << rnd.randrange(8)     # a bit, anywhere
        if how in (2, 3, 4):                     # (the lengths in the headers as they are now)
            struct.pack_into(">H", f, 16, len(f) - 14)
            struct.pack_into(">H", f, 38, max(len(f) - 34, 0))
        if how < 5 and len(f) >= 42: f[40:42] = b"\0\0"                         # (no checksum: it counts as it is)
        came("damaged %d (%d)" % (i, how), bytes(f), st)

def test_dhcp():
    """`dhask`, `dhsend`, `dhcp` (an image without an address of its own) against dhcp.asm's
    rules (`dh_asks`, `dh_model`): when a question is due and what it says on the wire, byte
    for byte; each rule an answer has to keep, kept and broken; offers, yes and no, and what
    they leave in MYIP, DHA, DHB, DHT; options cut short, too long, behind the end; and
    while there is no address, no answer to ARP or TCP for 0.0.0.0. Through `tcp`, as a
    frame comes."""
    r, mac, FR, cases, rnd = Run(), os.urandom(6), bss("FR_OFF"), [], random.Random(os.urandom(8))
    table_setup(r)                               # (CNTDIV: `clock`)
    poke(r, bss("MAC"), mac + b"\xa5\x5a")
    if sym("DRBG"): poke(r, bss("HKS"), os.urandom(176))        # (`rand`'s key, which `secrets` makes: zeros give few numbers)
    A, A2, ip4 = bytes([10, 0, 2, 77]), bytes([10, 0, 2, 99]), lambda b: int.from_bytes(b, "little")
    def state(**k):                              # asking for any address, for the first time
        st = dict(MYIP=0, DHA=0, DHB=1, DHT=rnd.getrandbits(32), DHX=os.urandom(8))
        st.update(k)
        return st
    def go(what, name, st, fn, *more):           # the call, and what it left
        poke(r, SH + sym("MYIP"), struct.pack("<4I", *(st[k] for k in DHS)) + st["DHX"])
        _, j, k = sends(r, fn, n=2)
        cases.append((what, name, st, more, j, k, r.call("tnop", dump=(SH + sym("MYIP"), 24), name="state"),
                      r.call("tnop", dump=(bss("TNOW"), 4), name="TNOW")))
    def ask(name, now, **k):
        st = state(**k)
        poke(r, bss("TNOW"), struct.pack("<I", now))
        go("ask", name, st, "dhask", now)
    def came(name, f, st=None, n=None, behind=None, **k):
        st = st or state(**k)                    # (behind the frame: what FR may have of another)
        fr = f + (bytes([rnd.choice([0, 53, 51, 54, 255, 1, 5])]) + os.urandom(99) if behind is None else behind)
        poke(r, FR, fr)
        poke(r, bss("RXLEN"), struct.pack("<I", len(f) if n is None else n))
        go("came", name, st, "tcp", fr, len(f) if n is None else n)
    for tries in range(8):                       # dhask: due, or not; with an address, or none
        for late in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff, rnd.getrandbits(32)):
            t = rnd.getrandbits(32)
            ask("dhask %d, %x late" % (tries, late), t, DHB=tries, DHT=u32(t - late), DHA=ip4(os.urandom(4)),
                MYIP=ip4(A) if rnd.random() < .5 else 0)
    dh_cases(came, state, rnd, A, A2, ip4)
    bad, xids = r.run(cpu="max"), set()
    for what, name, st, more, j, k, si, ti in cases:
        got = dict(zip(DHS, struct.unpack("<4I", r.res[si][2][:16])), DHX=r.res[si][2][16:])
        if what == "ask":
            want, kind = dh_asks(st, *more)
            if kind: want["DHX"] = got["DHX"][:4] + want["DHX"]; xids.add(got["DHX"][:4])
            else: want["DHX"] = st["DHX"]
            msg = [dh_ours(mac, want, kind)] if kind else []
        else:
            want, req = dh_model(st, *more, struct.unpack("<I", r.res[ti][2])[0])
            msg = [dh_ours(mac, want, 3, *req)] if req else []
        fs = sent(r, k)
        ok = got == want and [f for f, _ in fs] == msg and kept(r, j)
        ok = ok and all(rest == bytes(2) + b"\xee" * (len(rest) - 2) for _, rest in fs)
        if not ok:
            bad += 1
            if bad < 6: print("FAIL %s:\n  left %s\n  want %s\n  sent %s\n  want %s" % (
                name, got, want, [f.hex() for f, _ in fs], [f.hex() for f in msg]))
    asked = sum(1 for c in cases if c[0] == "ask" and dh_asks(c[2], *c[3])[1])
    if len(xids) != asked or asked < 20: bad += 1; print("FAIL dhask: %d questions, %d numbers" % (asked, len(xids)))
    at = SYM["ecout"][0] + 12 - SYM["_start"][0]                 # (where `dhask` goes when it is not yet time)
    if open(build + "/kernel8.img", "rb").read()[at:at + 4] != bytes.fromhex("c0035fd6"):
        bad += 1; print("FAIL dhask: `ecout` + 12 is not a `ret`")
    return bad
test_dhcp.need = "dhcp"

# --- More than one processor: the rings, whose frame is whose, the lock, a slot that changes hands ---
SHR = 0x41200000                         # test/drv.s: x26, what the processors share
def shr(n): return SHR + sym(n)

def test_ring():
    """`drain` (virtio.s) with `rput`, `ringn`, `ringd`, `bdrain` (poll.s), on a receive queue
    that is only memory: every frame the card has goes to the ring of the processor that the
    last word of `prf` names among NCPUM + 1 (with one processor: its own, and nothing is
    hashed), in order, its length in front of it, its buffer back to the card; one that is
    too long goes nowhere, nor does one whose ring is full. Each processor then finds its
    own in its ring, in place, one after the other (FR is its frame again when `poll` says
    so, where there is none: the tests' `tring` does the same).
    `bdrain` is `drain` on the first processor and nothing on another, and keeps x0-x15, x18
    and x29 (with a frame to move, too).
    Whose frame it is, where the image has more than TCP over IPv4: UDP over IPv4 is the first
    processor's whatever its hash, in an image that asks for its address (`dhcp`); a frame of
    IPv6 goes by `prf6`, in an image that has an address for it, and that is the hash `find`
    leaves in HKO when the frame's processor takes it through `tcp` where it lies (`tcp6`)."""
    import socket
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL ring:", what)
    has6, hasdh = "tcp6" in SYM, "dhcp" in SYM
    table_setup(r, lo=0x45000000)        # (for `tcp`: before what follows, which `tables` would undo)
    ours6 = socket.inet_pton(socket.AF_INET6, open(build + "/ip6").read().strip()) if has6 else os.urandom(16)
    poke(r, bss("MAC"), os.urandom(6))
    rq, RB, n, N = 0x44000000, 0x44200000, 4, 256
    rstep = 4 * n * 64 + (n + 1) * 2048
    hks = os.urandom(176)
    poke(r, bss("HKS"), hks)
    poke(r, bss("VRX"), struct.pack("<QI", rq, 2**32 - N))
    poke(r, bss("HSMASK"), struct.pack("<I", n - 1))
    poke(r, bss("RSTEP"), struct.pack("<I", rstep))
    poke(r, bss("MYRING"), struct.pack("<Q", RB))
    poke(r, rq, struct.pack("<HH", 1, 0))                       # the used ring: NO_NOTIFY, nothing yet
    poke(r, rq + sym("Q_AVAIL") + 2, struct.pack("<H", N))      # all N buffers are the card's
    came, back, put, took = 0, 0, [0] * 4, [0] * 4              # frames the card had, buffers it has again; in each ring, out of it
    pend, waits = [], [[] for _ in range(4)]                    # frames the card has (and where); frames in each ring
    seen = set()
    ring = lambda p: RB + p * rstep
    class Fr(bytes): pass
    def frame(n, kind="tcp"):            # of n bytes; what lies behind it in its buffer is read too (`prf`)
        f = bytearray(tcp_frame(os.urandom(4), random.getrandbits(16), n=max(n, 64)))
        if kind == "udp": f[23] = 17
        if kind == "syn6":               # a SYN over IPv6 for our address, as it comes
            src = os.urandom(16)
            f = frame6(src, ours6, 6, tcp6_body(src, ours6, random.getrandbits(16) | 1024, 443, random.getrandbits(32), 0, 2,
                                                0xffff, bytes([2, 4, 5, 160])))
            n = len(f)
        f = Fr(f)
        f.n, f.kind = n, kind
        return f
    def whose(f, ncpum):                 # the processor a frame is for (`rput`)
        if hasdh and f[12:14] == b"\x08\x00" and f[23] == 17: return 0
        h = prf6_model(hks, f[22:38], f[54:58]) if has6 and f[12] & 0x80 else prf_model(hks, f)
        f.h = h
        return struct.unpack("<I", h[12:16])[0] & ncpum
    def arrive(frames, ncpum, how="drain", first=True):
        """The card has these frames, each in a buffer of its choice; then `drain` (or `bdrain`;
        first: on the first processor)."""
        nonlocal came, back
        ids = random.sample([i for i in range(N) if i not in [q for q, _ in pend]], len(frames))
        for j, (i, f) in enumerate(zip(ids, frames)):
            poke(r, rq + sym("Q_BUF") + 2048 * i, f)
            poke(r, rq + 4 + 8 * ((came + j) % N), struct.pack("<II", i | random.getrandbits(8) << 8, f.n + 12))
            pend.append((i, f))
        came += len(frames)
        poke(r, rq + 2, struct.pack("<H", came & 0xffff))
        poke(r, shr("NCPUM"), struct.pack("<II", ncpum, ncpum + 1))             # (and NCPUA)
        i, j = regs(r, how)
        checks.append(lambda: kept(r, j) or fail(how + " changed one of x19-x22"))
        if first:
            if back % N + len(pend) <= N:
                r.call("tnop", dump=(rq + sym("Q_AVAIL") + 4 + 2 * (back % N), 2 * len(pend)),
                       want=b"".join(struct.pack("<H", i) for i, _ in pend), name="which buffers are the card's again")
            for _, f in pend:
                if f.n > 1514: continue
                p = whose(f, ncpum)
                if f.kind == "udp" and struct.unpack("<I", prf_model(hks, f)[12:16])[0] & ncpum: seen.add("udp")
                if put[p] - took[p] >= n: continue               # full: lost
                at = ring(p) + (put[p] % n + 1) * 2048
                r.call("tnop", dump=(at, 4), want=struct.pack("<I", f.n), name="length in ring %d" % p)
                r.call("tnop", dump=(at + 16, f.n), want=f[:f.n], name="frame in ring %d" % p)
                waits[p].append((at + 16, f.n, f))
                put[p] += 1
            back += len(pend)
            pend.clear()
        r.call("tnop", dump=(rq + sym("Q_AVAIL") + 2, 2), want=struct.pack("<H", N + back & 0xffff), name="buffers back")
        for p in range(4):
            r.call("tnop", dump=(ring(p), 4), want=struct.pack("<I", put[p]), name="frames put into ring %d" % p)
        return j
    def take(p, k):
        """Processor p takes k frames out of its ring (or finds none)."""
        poke(r, bss("MYRING"), struct.pack("<Q", ring(p)))
        for _ in range(k):
            at, ln, _ = waits[p].pop(0) if waits[p] else (0, None, None)
            i = r.call("tring", dump=((at or ring(p) + 16) - 16, 4), want=None if ln is None else struct.pack("<I", ln), name="its length")
            j = r.call("tx25")
            checks.append(lambda i=i, j=j, at=at, p=p: (r.res[i][0] == at and r.res[j][0] == bss("FR_OFF"))
                          or fail("processor %d: frame at %#x, not %#x; x25 %#x after" % (p, r.res[i][0], at, r.res[j][0])))
            took[p] += at != 0
        r.call("tnop", dump=(ring(p) + 64, 4), want=struct.pack("<I", took[p]), name="frames taken out of ring %d" % p)
        poke(r, bss("MYRING"), struct.pack("<Q", RB))
    def serve(p, ncpum):
        """Processor p takes its next frame, a SYN over IPv6, through `tcp` where it lies: one
        SYN-ACK, and in HKO the hash that sent the frame to p."""
        poke(r, bss("MYRING"), struct.pack("<Q", ring(p)))
        at, ln, f = waits[p].pop(0)
        i, j, k = sends(r, "trtcp")
        g = r.call("tnop", dump=(bss("HKO"), 16), name="HKO")
        def look():
            h, x0, out = r.res[g][2], reg(r, j)[0], sent(r, k)
            ok = x0 == at and kept(r, j) and len(out) == 1 and h == f.h and struct.unpack("<I", h[12:16])[0] & ncpum == p
            ok or fail("a SYN over IPv6 in ring %d of %d: taken at %#x (%#x), %d frames sent, HKO %s (%s)"
                       % (p, ncpum + 1, x0, at, len(out), h.hex(), f.h.hex()))
        checks.append(look)
        took[p] += 1
        seen.add(("syn6", ncpum, p))
        r.call("tnop", dump=(ring(p) + 64, 4), want=struct.pack("<I", took[p]), name="frames taken out of ring %d" % p)
        poke(r, bss("MYRING"), struct.pack("<Q", RB))
    sizes = (60, 61, 590, 1514, 1515, 14, 2000, 1513, 64)
    arrive([frame(60), frame(1514), frame(1515), frame(61)], 0)             # one processor: 3 of 4 fit
    arrive([frame(100), frame(101)], 0)                                    # the second finds the ring full
    take(0, 2); arrive([frame(102), frame(1000), frame(103)], 0); take(0, 5)   # round the ring; then none
    for ncpum in (1, 3, 3, 1, 0, 3) * 3:
        arrive([frame(random.choice(sizes)) for _ in range(random.randint(1, 9))], ncpum)
        for p in random.sample(range(4), 4): take(p, random.randint(0, 5))
    for p in range(4): take(p, 5)
    for ncpum in (1, 3, 1, 3, 3, 1):                                       # UDP over IPv4, and IPv6
        arrive([frame(random.choice((60, 342, 590)), "udp") for _ in range(2)] + [frame(0, "syn6") for _ in range(3)], ncpum)
        for p in range(4):
            while waits[p]:
                if has6 and waits[p][0][2].kind == "syn6": serve(p, ncpum)
                else: take(p, 1)
    poke(r, bss("CPUN"), struct.pack("<I", 2))                             # `bdrain` on another processor:
    arrive([frame(200), frame(201)], 3, "bdrain", first=False)             # nothing moves;
    poke(r, bss("CPUN"), struct.pack("<I", 0))
    arrive([frame(202)], 3, "bdrain")                                      # on the first: all three
    for k in range(4):                                                     # and what it keeps, with frames to move
        j = arrive([frame(random.choice(sizes)) for _ in range(k)], 3, "tbd")
        checks.append(lambda j=j, k=k: reg(r, j)[0] == 0 or fail("bdrain, %d frames: changed %d of x0-x15, x18, x29" % (k, reg(r, j)[0])))
    bad += r.run()
    for c in checks: c()
    if not all(put) or sum(put) == came: fail("the test's own: rings unused %s, or nothing lost (%d of %d)" % (put, sum(put), came))
    if hasdh and "udp" not in seen: fail("the test's own: no UDP frame whose hash names another processor")
    if has6 and len([1 for x in seen if x[:2] == ("syn6", 3)]) < 2: fail("the test's own: IPv6 for one processor only %s" % seen)
    return bad

def test_cpus():
    """What a processor has to itself by its number (CPUN) among the NCPUA = NCPUM + 1 that take
    frames: `hsnew` gives it the handshake buffers of its number, every NCPUAth, HSNEXT moving
    on by as many from CPUN (`apgo`); `ooent` (and with it `oohold`) puts a client's early
    segment where the hash's last word says, whose low bits are the processor its frames go
    to (`rput`, test_ring); `tidle` looks only at the places of SYNs of late that are its
    number's: THAND moves on by NCPUA from CPUN too, eight places a turn."""
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL cpus:", what)
    HS, C_HS, nb, area = sym("HS_SHIFT"), sym("C_HS"), 16, 0x46000000
    can = [0xa0a0, 0xa1a1, 0xa2a2, 0xa3a3, 0xa4a4]
    poke(r, bss("HSMASK"), struct.pack("<I", nb - 1))
    for ncpum, cpun in ((3, 2), (1, 1), (3, 0), (0, 0), (3, 3)):
        hs, sl, nxt, n = area, area + (nb << HS), cpun, nb // (ncpum + 1)
        area += (nb << HS) + 0x10000
        poke(r, bss("HSP"), struct.pack("<Q", hs))
        poke(r, bss("HSNEXT"), struct.pack("<I", nxt))
        poke(r, bss("CPUN"), struct.pack("<I", cpun))
        poke(r, shr("NCPUM"), struct.pack("<II", ncpum, ncpum + 1))         # (and NCPUA)
        owner, got = {}, []
        for k in range(n + 3):           # as many slots as it has buffers, each with an address; then three more
            slot = sl + 128 * k
            poke(r, slot, struct.pack("<I", 0x0a000001 + k))
            if k == n + 1: poke(r, owner[cpun + ncpum + 1] + C_HS, bytes(2))   # (its second buffer's owner let go of it)
            for _ in range(16):
                b, nxt = nxt % nb, u32(nxt + ncpum + 1)
                if b not in owner or (k == n + 1 and b == cpun + ncpum + 1): break
            owner[b] = slot
            got.append(b)
            i, j = regs(r, "hsnew", *can, s={24: slot})
            r.call("tnop", dump=(hs + (b << HS), 16), want=struct.pack("<QQ", slot, 0), name="hsnew %d of %d: buffer %d" % (cpun, ncpum + 1, b))
            r.call("tnop", dump=(slot + C_HS, 2), want=struct.pack("<H", b + 1), name="hsnew: C_HS")
            r.call("tnop", dump=(bss("HSNEXT"), 4), want=struct.pack("<I", nxt), name="hsnew: HSNEXT")
            checks.append(lambda j=j, at=hs + (b << HS), t=(cpun, ncpum, k): (
                reg(r, j)[19] == at and [reg(r, j)[x] for x in range(5)] == can
                and all(reg(r, j)[x] == KEEP[x] for x in (20, 21, 22)) or fail("hsnew %d of %d, slot %d" % t)))
        if any(b & ncpum != cpun for b in got) or len(set(got[:n])) != n: fail("the test's own: buffers %s" % got)
        for b in range(nb):              # (and nobody else's buffer has been touched)
            if b & ncpum != cpun: r.call("tnop", dump=(hs + (b << HS), 16), want=bytes(16), name="another's buffer %d" % b)
    poke(r, bss("CPUN"), bytes(4))
    oo, hks = area, os.urandom(176)      # ooent: the place, and whose processor's it is
    poke(r, bss("OOBASE"), struct.pack("<Q", oo))
    for i in range(24):
        ncpum = (0, 1, 3)[i % 3]
        h = prf_model(hks, tcp_frame(os.urandom(4), random.getrandbits(16)))
        w = struct.unpack("<I", h[12:16])[0]
        poke(r, bss("HKO"), h)
        _, j = regs(r, "ooent", *can)
        checks.append(lambda j=j, w=w, ncpum=ncpum: (
            reg(r, j)[3] == oo + ((w & nb - 1) << 11) and (reg(r, j)[3] - oo >> 11) & ncpum == w & ncpum
            or fail("ooent: place %#x for the word %#x" % (reg(r, j)[3] - oo, w))))
    tmf, tmt, places, old = area + 0x100000, area + 0x110000, 32, 0xc0000000   # tidle: the hand
    poke(r, bss("TMF"), struct.pack("<QQ", tmf, tmt))
    poke(r, bss("CNTDIV"), struct.pack("<Q", 1 << 62))          # (the time is 0, and stays so)
    for ncpum, cpun, hand in ((3, 2, 6), (1, 1, 31), (0, 0, 7), (3, 0, 0xfffffffc), (3, 3, 4 * places + 3)):
        poke(r, bss("THAND"), struct.pack("<II", hand, places - 1))
        poke(r, bss("CPUN"), struct.pack("<I", cpun))
        poke(r, shr("NCPUM"), struct.pack("<II", ncpum, ncpum + 1))
        t = [old] * places               # a SYN in every place, all of them long due
        poke(r, tmt, struct.pack("<%dI" % places, *t))
        for step in range(places // (ncpum + 1) + 2):
            for look in range(8):        # (eight of its places, or up to one that has a SYN)
                at, hand = hand % places, u32(hand + ncpum + 1)
                if t[at]: break
            if t[at]: t[at] = 0          # (the one that is answered again; its frame is nobody's: all zeros)
            poke(r, bss("TLAST"), struct.pack("<I", 1))
            r.call("tidle")
            r.call("tnop", dump=(tmt, 4 * places), want=struct.pack("<%dI" % places, *t), name="tidle %d of %d, step %d: TMT" % (cpun, ncpum + 1, step))
            r.call("tnop", dump=(bss("THAND"), 4), want=struct.pack("<I", hand), name="tidle %d of %d, step %d: THAND" % (cpun, ncpum + 1, step))
        if [i for i in range(places) if not t[i]] != [i for i in range(places) if i & ncpum == cpun]: fail("the test's own: places %s" % t)
    poke(r, bss("CPUN"), bytes(4))
    poke(r, shr("NCPUM"), struct.pack("<II", 0, 1))
    bad += r.run()
    for c in checks: c()
    return bad

def test_pair():
    """Two processors at once (QEMU -smp 2, each a thread of its own; test/drv.s: `tlock`,
    `trace`). The lock: both queue frames through `txbuf` and `txgo`, and what the one that
    has the queue does there, slowly, the other never does meanwhile: no frame's place given
    twice, none lost. A slot that changes hands: its owner's processor says "in use" and looks
    (`hold`) while another makes a new connection there (`tcp`: `find`, and the claim in
    `.Lmake`), thousands of times, each a little earlier or later than the other: every time
    the slot is the one's or the other's, and `hold` says which; and each of them wins often."""
    bad = 0
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL pair:", what)
    def shared(r, rounds, **f):          # the block the two share (drv.s); its fields by their offsets
        z = r.space(96)
        b = bytearray(96)
        for k, v in dict({"16": r.space(2048), "24": r.space(0x4000) + 0x4000, "40": rounds}, **f).items():
            struct.pack_into("<Q", b, int(k), v)
        poke(r, z, bytes(b))
        return z
    two = dict(cpu="max", qemu=["-smp", "2"], timeout=120)
    # the lock
    r, tq, rounds = Run(), 0x44100000, 30000
    poke(r, TXV, bytes(8))               # (the card's own `txbuf` and `txgo`)
    poke(r, tq, struct.pack("<HH", 1, 0))                       # the used ring: NO_NOTIFY
    poke(r, bss("VTX"), struct.pack("<QIIQ", tq, 2**32 - 256, 0, tq + sym("Q_BUF")))
    z = shared(r, rounds, **{"32": sym("tlw")})
    i = r.call("tlock", z, dump=(z + 80, 8), want=struct.pack("<Q", 2 * rounds), name="frames counted under the lock")
    r.call("tnop", dump=(tq + sym("Q_AVAIL") + 2, 2), want=struct.pack("<H", 2 * rounds & 0xffff), name="frames queued")
    r.call("tnop", dump=(shr("TXLOCK"), 4), want=bytes(4), name="TXLOCK at the end")
    bad += r.run(**two)
    if r.res[i][0]: fail("two had the transmit queue at once (a frame's place was %#x)" % r.res[i][0])
    # a slot that changes hands
    env, r, rounds = table_env(), Run(), 20000
    table_setup(r)
    hks, PS, idle = os.urandom(176), sym("PSLOT"), sym("IDLE")
    poke(r, bss("HKS"), hks)
    poke(r, bss("PT", 8), struct.pack("<Q", 1))                 # one bucket for port 80: all 16 slots of it in use,
    for k in range(16): poke(r, env["PT"] + k * PS, os.urandom(3) + b"\x01" + os.urandom(3) + b"\0")
    x = tcp_frame(bytes([10, 0, 2, 40]), 4000, 80)              # and one of them, X's, long quiet
    slot, was = env["PT"] + 11 * PS, x[26:30] + x[34:36] + bytes([0, -(idle + 3) & 255])
    poke(r, bss("FR_OFF"), x)
    # Y: the first packet after our SYN-ACK (the cookie: `ckx`), with nothing in it
    ip, port, seq = bytes([10, 0, 2, 41]), 5000, random.getrandbits(32)
    y = bytearray(tcp_frame(ip, port, 80, n=128))
    w = struct.unpack("<I", prf_model(hks, bytes(y))[8:12])[0]
    ack = u32((((seq - 1 << 14) ^ w) & 0xffffffc0 | 1) + 1)
    y[12:26] = b"\x08\x00\x45\x00" + struct.pack(">H", 40) + bytes(4) + b"\x40\x06" + bytes(2)
    y[38:46] = struct.pack(">II", seq, ack)
    y[50:54] = bytes(4)
    y[50:52] = struct.pack("<H", inet(bytes(y[26:34]) + b"\0\x06" + struct.pack(">H", 20) + bytes(y[34:54])))
    fr2 = r.space(16 + 2048) + 16        # the second one's FR, and in front of it its frame's length (RXLEN)
    poke(r, fr2 - 16, struct.pack("<I", 60))
    poke(r, bss("NOW"), bytes(1))
    yb, sink = r.data(bytes(y)), r.space(4096)
    z = shared(r, rounds, **{"16": fr2, "48": slot, "56": int.from_bytes(was, "little"), "64": yb, "72": sink})
    i = r.call("trace", z, dump=(z + 80, 8))
    j = r.call("tnop", dump=(slot, 24))
    bad += r.run(**two)
    taker, owner = struct.unpack("<II", r.res[i][2])
    print("     (pair: of %d rounds the taker got the slot in %d, its owner kept it in %d)" % (rounds, taker, owner))
    if r.res[i][0]: fail("%d times `hold` and the slot did not agree on whose it is" % r.res[i][0])
    if taker + owner != rounds or min(taker, owner) < rounds // 100: fail("the test's own: one of the two hardly ever won")
    return bad

def test_genet():
    """genet.s, the Pi's card, in an image made for it (make test: build-testg), on a machine
    that has no such card: its registers are RAM there (plat.inc), and the card is this test,
    which writes what a GENET would have written before a call and reads what it would see
    after; or, where it must do something by itself, the second processor (test/drv.s:
    tgcard). The layout is Linux's bcmgenet.h and U-Boot's bcmgenet.c, as genet.s has it.
    What a real one does otherwise (it takes a word at a time: an `stp` loses its upper word)
    RAM cannot show: that was found on a Pi 4.
    `drain`: the frames the card has put in (RDMA's producer index ahead of our consumer
    index, 16 bits of each: what is above them in the card's is its count of discards) go to
    the rings (`rput`: whose, as in test_ring), from the buffers their descriptors name, less
    the two bytes the card puts in front, with the length the descriptor says less those two;
    one with an error bit, or longer than 1518, or shorter than its two bytes goes nowhere, one
    of 1515 to 1518 is cut to 1514; every other bit of the descriptor is nobody's business. Each
    buffer is the card's again: the consumer index moves past it. The descriptor is the
    index's low 8 bits: round 255 and round 0xffff, where the register gets 0x10000 from us
    (a card may keep 16 bits of that, or all: both go on right). All 256 at once.
    `txbuf`, `txgo`: `txbuf` says TXF, 2 KiB of the processor's own, and takes no lock. `txgo`
    copies the frame that was built there into the card's buffer of our producer index's low
    8 bits, which is where start.s and `nicinit` have it: in the second 512 KiB of the block
    8 MiB behind the first processor's BSS, and that BSS is the one x26 is in (at its first
    byte, as in every test here; or SHARED into it, as after a real start: tx26). What the
    descriptor says of its buffer is not asked: whatever is there (the buffer, 0, anything;
    another place in memory, where then nothing goes) is there afterwards. In the buffer: the
    frame's bytes, and of what lay behind them at TXF no more than up to the next multiple
    of 16; nothing else in the block changes. Frames of 1 to 1536 bytes, 60 and 1514 and
    every remainder of 16 among them. The descriptor says the length, QTAG 0x3f, SOP, EOP
    and CRC, the index is one more, and the lock is free; x0-x6 and x20-x22 as they were,
    x19 what `txbuf` says. Round the ring and round the index, as above.
    `gtab`: GTAB is the registers and values of U-Boot's bcmgenet.c in its order (the test
    has them from there), and after each of its two tables the registers have what was
    written last, and no other word of the card's 24 KiB has changed.
    With the card at work on the second processor: `mdio` writes its command, then that with
    START_BUSY, and returns what the PHY said once that bit is off. 300 frames through
    `txbuf` and `txgo` as a caller has them (tsend: every register kept, both ways), into a
    ring that is all but full, and five times full: then the one that waits gives the lock
    up (the card takes it, and keeps it for a while), sees to a frame that comes in
    meanwhile (`bdrain`: the card waits for that), and goes on when the card has sent 1, 2,
    255 or 256 frames; the card finds each frame whole in its buffer when its turn comes.
    The first of the 300 while the lock is another's, with room in the ring: `txgo` waits
    (a frame that comes in then is taken out, which only one that waits does), and has put
    nothing in when the lock is given back.
    Two processors at once, each with 120 frames built in memory of its own (tgtwo): every
    frame is in the ring once and whole, each processor's in its order.
    `nicinit` as a whole, eight times, with the second processor as the PHY, and as the
    firmware every other time (its mailbox full at first, where a message would be lost;
    then empty; then with an answer to something else; our address is in the message only
    with the answer to it: `nicinit` waits each time): its message and where it says that
    is; MAC; every one of the card's registers afterwards (GTAB's, the card's two counts
    and ours with them at 0: the registers here take what is written, our address, all 512 descriptors with the buffers they name, the
    MAC's side of RGMII, and the speed, for each of the eight things a PHY may say was
    agreed); what it asked and told the PHY, in order (the clock delays as Linux sets them
    for "rgmii-rxid", the link's state until it is up and negotiated); x19 512 KiB on,
    x20-x22 as they were. The last one's block is where a real start has it, and a frame
    after it, with x26 as that start has it, is in the buffer `nicinit`'s descriptor names.
    And in genet.s no access wider than a word, nor a pair, but those to memory named here
    (the card's block, the BSS): the card takes a word at a time, which RAM does not show.
    Nor does QEMU show what a `wfe` waits for (there it goes on at once): on a Pi it is the
    counter's event stream, so CNTHCTL_EL2 is written, with EVNTEN, before the image's first
    `wfe` (start.s; `poll`'s nap is one, poll.s): without it a Pi would sleep through every frame."""
    r, bad, checks = Run(), 0, []
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL genet:", what)
    ram = {"stp x2, x1, [x19]", "ldur x10, [x19, #20]", "str x10, [x28, #MAC]",   # the mailbox's
           "ldr q0, [x28, x16]", "str q0, [x17, x16]"}                         # message; txgo's copy
    wide = re.compile(r"(ldn?p|stn?p|ld[1-4]|st[1-4])\s|(ld[a-z]*r|st[a-z]*r)\s+[xqdv]")
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "genet.s"))
    for n, line in enumerate(src, 1):
        code = re.sub(r"^\s*\w*:", "", line.split("//")[0]).strip()
        if wide.match(code) and code not in ram:
            fail(f"genet.s:{n}: {code}: the card takes a word at a time (or name the memory here)")
    code = open(build + "/kernel8.img", "rb").read()[:sym("robase") - sym("_start") & -4]
    code = struct.unpack(f"<{len(code) // 4}I", code)
    WFE, MSR = 0xd503205f, 0xd51ce101                            # (msr cnthctl_el2, x1; before it: movz x1, #...)
    on = [i for i in range(1, len(code)) if code[i] == MSR and code[i - 1] & 0xffe0009f == 0xd2800081]
    if WFE not in code or not on or on[0] > code.index(WFE):
        fail("a `wfe` in the Pi's image, and no event stream (CNTHCTL_EL2.EVNTEN) before it to end it")
    G = sym("GENET")
    RD, TD = G + sym("RDMA"), G + sym("TDMA")
    RP, RC = RD + sym("DMA_PROD_INDEX_R"), RD + sym("DMA_CONS_INDEX_R")
    TC, TP = TD + sym("DMA_CONS_INDEX_T"), TD + sym("DMA_PROD_INDEX_T")
    blk8 = lambda x26: (x26 & -sym("CPUBSS")) + 0x800000         # the card's block, where start.s has it: 8 MiB behind the
    BLK, X26 = blk8(SHR), BSS + sym("SHARED")                    # first processor's BSS, which x26 is in: at its first byte
    rxb = lambda i: BLK + 2048 * (i & 255)                       # here (SHR), SHARED into it after a real start (X26)
    txb = lambda i, b=BLK: b + 0x80000 + 2048 * (i & 255)
    has6, hasdh = "tcp6" in SYM, "dhcp" in SYM
    hks, RB = os.urandom(176), 0x44200000
    poke(r, bss("HKS"), hks)
    poke(r, bss("MYRING"), struct.pack("<Q", RB))
    def descs():                         # both rings' descriptors, as `nicinit` leaves them
        poke(r, RD, b"".join(struct.pack("<III", 0x08008000, rxb(i), 0) for i in range(256)))
        poke(r, TD, b"".join(struct.pack("<III", 0, txb(i), 0) for i in range(256)))
    descs()
    class Fr(bytes): pass
    def frame(n, kind="tcp", st=0x6000, ln=None):
        """A frame of n bytes as the card has it: st = its descriptor's low 16 bits (SOP | EOP,
        and what else the test says), ln = the length there (n + 2 if the test says nothing)."""
        f = bytearray(tcp_frame(os.urandom(4), random.getrandbits(16), n=max(n, 64)))
        if kind == "udp": f[23] = 17
        if kind == "v6":
            src, dst = os.urandom(16), os.urandom(16)
            f = bytearray(frame6(src, dst, 6, tcp6_body(src, dst, random.getrandbits(16), 443, 1, 2, data=os.urandom(max(n - 74, 0)))))
        f = Fr(bytes(f[:n]) + os.urandom(2040 - n))      # (and what lies behind it in its buffer)
        f.n, f.st, f.ln = n, st, n + 2 if ln is None else ln
        f.take = not st & 0x1f and 2 <= f.ln <= 1520
        f.len = min(f.ln - 2, 1514)
        return f
    def whose(f, ncpum):                 # the processor a frame is for (`rput`)
        if hasdh and f[12:14] == b"\x08\x00" and f[23] == 17: return 0
        h = prf6_model(hks, f[22:38], f[54:58]) if has6 and f[12] & 0x80 else prf_model(hks, f)
        return struct.unpack("<I", h[12:16])[0] & ncpum
    seen = set()
    def arrive(frames, at, ncpum=0, n=4, held=0, how="drain", cpun=0, keep16=False):
        """The card has put these frames in, from index `at` on, where our index is (at: its 32
        bits as the register has them); each ring has n places, `held` of them taken; then
        `drain` (or how). Returns what the consumer index must be after."""
        rstep = 4 * n * 64 + (n + 1) * 2048
        poke(r, bss("HSMASK"), struct.pack("<I", n - 1))
        poke(r, bss("RSTEP"), struct.pack("<I", rstep))
        poke(r, shr("NCPUM"), struct.pack("<II", ncpum, ncpum + 1))
        poke(r, bss("CPUN"), struct.pack("<I", cpun))
        c0 = random.getrandbits(32)      # where each ring's counts are
        for p in range(4):
            poke(r, RB + p * rstep, struct.pack("<I", c0))
            poke(r, RB + p * rstep + 64, struct.pack("<I", u32(c0 - held)))
        for j, f in enumerate(frames):
            i = at + j & 255
            poke(r, RD + 12 * i, struct.pack("<I", (f.ln & 0xfff) << 16 | random.getrandbits(4) << 28 | f.st))
            poke(r, rxb(i), os.urandom(2) + f)
        poke(r, RC, struct.pack("<I", at))
        poke(r, RP, struct.pack("<I", (at + len(frames) & 0xffff) | random.getrandbits(16) << 16))
        if how == "tbd":
            j = r.call("tbd", s=KEEP)
            checks.append(lambda: r.res[j][0] == 0 or fail("bdrain, %d frames: changed %d of x0-x15, x18, x29" % (len(frames), r.res[j][0])))
        else:
            i, j = regs(r, how)
            checks.append(lambda: kept(r, j) or fail(how + " changed one of x19-x22"))
        put = [0] * 4
        if cpun: frames = []             # (`bdrain` on another processor: nothing moves)
        for f in frames:
            seen.add(("drop", f.st & 0x1f, f.ln) if not f.take else ("cut", f.ln) if f.ln > 1516 else "take")
            if not f.take: continue
            p = whose(f, ncpum)
            if f[12:14] == b"\x08\x00" and f[23] == 17 and struct.unpack("<I", prf_model(hks, f)[12:16])[0] & ncpum: seen.add("udp")
            if f[12] & 0x80 and p: seen.add("v6")
            if held + put[p] >= n: seen.add("full"); continue    # its ring is full: lost
            place = RB + p * rstep + ((c0 + put[p]) % n + 1) * 2048
            r.call("tnop", dump=(place, 4), want=struct.pack("<I", f.len), name="length in ring %d" % p)
            r.call("tnop", dump=(place + 16, f.len), want=f[:f.len], name="frame in ring %d" % p)
            put[p] += 1
        for p in range(4):
            r.call("tnop", dump=(RB + p * rstep, 4), want=struct.pack("<I", u32(c0 + put[p])), name="frames put into ring %d" % p)
        after = u32(at + len(frames))
        r.call("tnop", dump=(RC, 4), want=struct.pack("<I", after), name="RDMA's consumer index after %d frames from %#x" % (len(frames), at))
        return after & 0xffff if keep16 else after
    sizes = (60, 61, 64, 65, 127, 128, 129, 590, 1513, 1514)
    some = lambda k, kinds=("tcp",): [frame(random.choice(sizes), random.choice(kinds)) for _ in range(k)]
    at = arrive(some(3), 0)                                      # from where a card starts
    at = arrive([], at)                                          # nothing has come: nothing moves
    at = arrive(some(5), 0x00fd)                                 # round the ring: descriptors 253 to 255, 0, 1
    at = arrive(some(6, ("tcp", "udp", "v6")), 0xfffc, 3, n=8)   # round the index: the register gets 0x10002,
    at = arrive(some(4), at)                                     # and a card that kept that goes on right,
    at = arrive(some(3), at, keep16=True)                        # as does one that keeps 16 bits of it
    at = arrive(some(2), at)
    for st in (0x0001, 0x0002, 0x0004, 0x0008, 0x0010, 0x601f, 0x8000, 0x1000, 0x0fe0, 0xffe0):   # the error bits, and the others
        at = arrive([frame(100), frame(200, st=st), frame(300)], at, n=8)
    for ln in (0, 1, 2, 3, 16, 62, 1516, 1517, 1518, 1520, 1521, 1522, 2047, 2048, 4095):         # the length it says
        at = arrive([frame(0, ln=ln), frame(77)], at, n=8)
    at = arrive(some(6), at, n=4, held=1)                        # a ring with room for three: the rest is lost,
    at = arrive(some(2), at, n=4, held=4)                        # or with none; the buffers are the card's again
    for ncpum in (1, 3, 3, 1, 3):                                # whose frame it is (test_ring: `rput`)
        at = arrive(some(12, ("tcp", "tcp", "udp", "v6")), at, ncpum, n=16)
    at = arrive(some(256, ("tcp", "tcp", "udp", "v6")), 0x7fb3, 3, n=256)   # all 256 at once
    at = arrive(some(256), 0xff80, 0, n=256, keep16=True)        # and round the index with them
    at = arrive(some(3), at, 3, how="bdrain", cpun=2)            # `bdrain` on another processor: nothing;
    at = arrive(some(3), at, 3, how="bdrain")                    # on the first: `drain`,
    for k in range(4): at = arrive(some(k), at, 3, how="tbd")    # and it keeps what it says
    poke(r, bss("CPUN"), bytes(4))
    poke(r, shr("NCPUM"), struct.pack("<II", 0, 1))
    # `txbuf` and `txgo` (the card's own: test/drv.s calls them vtxbuf, vtxgo)
    can, TXF = [0xa0a0, 0xa1a1, 0xa2a2, 0xa3a3, 0xa4a4, 0xa5a5, 0xa6a6], bss("TXF")
    def send(n, at, sent=None, named=None, x19=None, x26=None):
        """A frame of n bytes goes out: our index (TDMA's producer index) is `at`, the card
        has sent up to `sent` (16 bits; above them whatever). named: what the descriptor
        says of where its buffer is (which `txgo` does not ask: anything, if not given);
        x26, if not the test's own. Returns our index after."""
        f, own, was = os.urandom(n), os.urandom(2048), os.urandom(2048 + 64)
        if sent is None: sent = at - random.choice((0, 1, 100, 255))
        if named is None: named = random.choice((txb(at), 0, 0x800, random.getrandbits(32)))
        buf, hi, lock = txb(at, blk8(x26 or SHR)), random.getrandbits(32), x26 or shr("TXLOCK")
        poke(r, TP, struct.pack("<I", at))
        poke(r, TC, struct.pack("<I", sent & 0xffff | random.getrandbits(16) << 16))
        poke(r, TD + 12 * (at & 255), struct.pack("<III", random.getrandbits(32), named, hi))
        poke(r, lock, bytes(4))
        poke(r, buf - 32, was)           # (the card's buffer, and what lies around it)
        _, g = regs(r, "vtxbuf", *can)
        r.call("tnop", dump=(shr("TXLOCK"), 4), want=bytes(4), name="TXLOCK after txbuf: not taken")
        checks.append(lambda: (reg(r, g)[19] == TXF and [reg(r, g)[x] for x in range(7)] == can and kept(r, g, but=(19,)))
                              or fail("txbuf: x19 = %#x for %#x, or a register changed" % (reg(r, g)[19], TXF)))
        poke(r, TXF, f + own[n:])
        a = can[:2] + [n] + can[3:5] + ([x26, sym("vtxgo")] if x26 else can[5:])     # (x26: by way of drv.s's tx26)
        _, h = regs(r, "tx26" if x26 else "vtxgo", *a, s={19: TXF if x19 is None else x19})
        checks.append(lambda: ([reg(r, h)[x] for x in range(7)] == a and kept(r, h, s={19: TXF}))
                              or fail("txgo, %d bytes at %#x: changed a register (x19 = %#x)" % (n, at, reg(r, h)[19])))
        end = (n & ~15) + 16             # (so far the copy goes: whole 16s, and what lay behind the frame with them)
        r.call("tnop", dump=(buf - 32, 2048 + 64), want=was[:32] + f + own[n:end] + was[32 + end:],
               name="the frame of %d bytes in the card's buffer %d, and nothing else there" % (n, at & 255))
        r.call("tnop", dump=(TXF, 2048), want=f + own[n:], name="the frame where it was built")
        r.call("tnop", dump=(TD + 12 * (at & 255), 12), want=struct.pack("<III", n << 16 | 0x7fc0, named, hi),
               name="descriptor %d: length, QTAG, SOP, EOP, CRC; and what it said of its buffer, as it was" % (at & 255))
        r.call("tnop", dump=(TP, 4), want=struct.pack("<I", u32(at + 1)), name="TDMA's producer index after %#x" % at)
        r.call("tnop", dump=(lock, 4), want=bytes(4), name="TXLOCK after txgo")
        return u32(at + 1)
    descs()
    at = 0
    sizes = (60, 1514, 42, 54, 86, 342, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 50, 51, 52, 53, 55, 56, 59, 61, 63, 64, 65, 590, 1499, 1500, 1513, 1535, 1536)
    assert {n % 16 for n in sizes} == set(range(16))             # (the test's own)
    for n in sizes:
        at = send(n, at)
    at = 0x00fe
    for n in (60, 1514, 77, 78): at = send(n, at)                # round the ring
    at = 0xfffe
    for n in (60, 1514, 79, 80): at = send(n, at)                # round the index: the register gets 0x10000,
    for n in (81, 82): at = send(n, at & 0xffff)                 # or a card keeps 16 bits of it
    at = send(83, 0x12345, 0x12345 - 255)                        # all but one are the card's still: room for one
    there, lay = 0x45000040, os.urandom(2048 + 64)               # a descriptor that names another place than its
    poke(r, there - 32, lay)                                     # buffer's: the frame is in the buffer all the same,
    at = send(84, at, named=there)                               # and nothing goes there;
    r.call("tnop", dump=(there - 32, 2048 + 64), want=lay, name="the place a descriptor named that is not its buffer: as it was")
    at = send(85, at, x19=0x1919)                                # the frame is where `txbuf` said, whatever x19 is;
    for n in (86, 1514, 60, 87): at = send(n, at + 125, x26=X26) # and x26 as a real start has it: the block is behind its BSS
    # `gtab` and its two tables (GTAB, os.s): what U-Boot's bcmgenet.c writes, in its order
    UM, RR, TR_, RG, TG = 0x0800, 0x3000, 0x5000, 0x3040, 0x5040   # UniMAC; ring 16's registers, RDMA's and TDMA's; and what their rings share
    ring = lambda b, t: [(b + 0x14, 0), (b + (0x00 if t else 0x2c), 0), (b + (0x2c if t else 0x00), 0), (b + 0x1c, 256 * 3 - 1)]   # start, read and write pointer, end
    seq1 = ([(0x0004, 3), (0x0008, 2), (0x0008, 0),                         # the port: an external PHY; the receive buffers flushed
             (UM + 0x08, 0), (UM + 0x08, 1 << 13 | 1 << 15), (UM + 0x08, 0),    # the MAC off, reset with its clock looped back, out of it
             (UM + 0x14, 1536), (0x0300, 2), (0x03b4, 1),                   # the longest frame; two bytes in front of each; RBUF_TBUF_SIZE_CTRL
             (TG + 4, 0), (RG + 4, 0), (UM + 0x334, 1), (UM + 0x334, 0),    # both DMAs off, the transmit side flushed
             (RG + 0xc, 8)] + ring(RR, 0) + [(RR + 0x10, 256 << 16 | 2048), (RR + 0x28, 5 << 16 | 16), (RG, 1 << 16),
             (TG + 0xc, 8)] + ring(TR_, 1) + [(TR_ + 0x24, 1), (TR_ + 0x28, 0), (TR_ + 0x10, 256 << 16 | 2048), (TG, 1 << 16)])
    seq2 = [(TG + 4, 1 << 17 | 1), (RG + 4, 1 << 17 | 1)]                   # ring 16's buffers, and the DMA on
    enc = lambda q: b"".join(struct.pack("<3H", o + 3, v & 0xffff, v >> 16) if v >> 16 else struct.pack("<2H", o + 1, v) if v
                             else struct.pack("<H", o) for o, v in q) + bytes(2)
    r.call("tnop", dump=(ro("GTAB"), len(enc(seq1) + enc(seq2))), want=enc(seq1) + enc(seq2), name="GTAB: the registers and values, in U-Boot's order")
    PAT, regs_ = 0x5a5a5a5a5a5a5a5a, {}
    r.call("tfill", G, G + 0x6000, PAT)
    for q, tab in ((seq1, ro("GTAB")), (seq2, ro("GTAB") + len(enc(seq1)))):
        regs_.update(q)
        _, j = regs(r, "t89", 0, 0, 0, 0, G, tab, sym("gtab"))
        d = r.call("tnop", dump=(G, 0x6000), name="the card's registers")
        def look(j=j, d=d, end=tab + len(enc(q)), now=dict(regs_)):
            got = struct.unpack("<%dI" % 0x1800, r.res[d][2])
            wrong = [(4 * i, got[i]) for i in range(0x1800) if got[i] != now.get(4 * i, PAT & 0xffffffff)]
            if wrong or reg(r, j)[4] != G or reg(r, j)[5] != end or not kept(r, j):
                fail("gtab: registers %s; x9 = %#x for %#x" % (["%#x = %#x" % w for w in wrong[:4]], reg(r, j)[5], end))
        checks.append(look)
    bad += r.run()
    for c in checks: c()
    # The card at work: the second processor (test/drv.s: tgcard)
    r, checks, n = Run(), [], 16
    for at_, b_ in ((bss("HSMASK"), struct.pack("<I", n - 1)), (bss("MYRING"), struct.pack("<Q", RB)), (RB, bytes(4)), (RB + 64, bytes(4)),
                    (shr("TXLOCK"), bytes(4)), (TXV, bytes(8)), (G + sym("MDIO_CMD"), bytes(4))):
        poke(r, at_, b_)
    descs()
    at0, had, ra = 0xfff8, 254, 0x80fe           # our index; frames the card still has; where the receive ring is
    come = [frame(61), frame(60), frame(1514), frame(333)]   # frames that come in while we wait: for the lock, then for room
    for j, f in enumerate(come):
        poke(r, RD + 12 * (ra + j & 255), struct.pack("<I", f.ln << 16 | f.st))
        poke(r, rxb(ra + j), os.urandom(2) + f)
    poke(r, RC, struct.pack("<II", ra, ra)[:4])
    poke(r, RP, struct.pack("<I", ra | 0x00070000))
    poke(r, TC, struct.pack("<II", (at0 - had & 0xffff) | 0x00030000, at0))     # (and TP behind it)
    script, phy = bytes([1, 1, 2, 255, 0]), [0x0123, 0xfedc, 0x7949, 0x796d]
    mlog, flog = r.space(64), r.space(8 * 1024)
    z, zb = r.space(144), bytearray(144)
    for o, v in ((16, r.space(2064) + 16), (24, r.space(0x4000) + 0x4000), (40, TC), (48, RP), (56, TD), (64, G + sym("MDIO_CMD")),
                 (72, r.data(struct.pack("<%dH" % len(phy), *phy))), (80, mlog), (88, r.data(script)), (96, flog), (104, len(come) - 1), (128, 0x5555)):
        struct.pack_into("<Q", zb, o, v)
    poke(r, z, bytes(zb))
    r.call("tgon", z)
    cmds = [0x04387007, 0x08380000, 0x043c8c55, 0x083c0000, 0x08210000, 0x08390000]   # to the PHY: writes (1 << 26) and reads (2 << 26)
    answers, said = [], iter(phy)
    for c in cmds:
        _, j = regs(r, "t89", 0x5555, c, 0, 0, G, 0, sym("mdio"))
        answers.append((j, c, next(said) if c >> 27 & 1 else c & 0xffff))
    def sum33(b):                        # (tgcard's sum of a frame's bytes)
        s = 0
        for x in b: s = 33 * s + x & 0xffffffff
        return s
    M, room, e, card = 300, 256 - had, 0, [(0, 0)] * had         # card: what it will have noted of each frame, in order
    sent, sends = 0, []                                          # frames the card has sent; our calls
    for m in range(M):
        if room == 0:                    # the ring is full: this one waits until the card has sent some
            k = script[e] or 256
            e, room, sent = e + 1, k, sent + k
        f = os.urandom((60, 1514, 61, 590, 42, 1513, 77, 342)[m % 8])
        if m == 0:                       # the first, with room in the ring, and the lock another's (tgcard has the rest)
            poke(r, shr("TXLOCK"), struct.pack("<I", 1))
            poke(r, z + 120, struct.pack("<Q", 1))
        _, j = regs(r, "tsend", r.data(f), 0, len(f))
        if m == 0:
            r.call("tnop", dump=(z + 120, 16), want=struct.pack("<QQ", 0, at0),
                   name="the lock another's: given back when txgo had waited; TDMA's producer index then")
        sends.append((j, f, at0 + m))
        card.append((len(f) << 16 | 0x7fc0, sum33(f)))
        room -= 1
    assert room and e == len(script)     # (the test's own: the last one leaves room, so the card does nothing after it)
    r.call("tgoff", z)
    r.call("tnop", dump=(z + 112, 8), want=struct.pack("<Q", e), name="how often the card found the ring full")
    r.call("tnop", dump=(flog, 8 * sent + 8), want=b"".join(struct.pack("<II", *c) for c in card[:sent]) + bytes(8),
           name="the frames as the card sent them: length and flags, and their bytes' sum")
    r.call("tnop", dump=(TC, 8), want=struct.pack("<II", (at0 - had + sent & 0xffff) | 0x00030000, u32(at0 + M)), name="TDMA's two indices")
    for _, f, at in sends[sent - had:]:                          # those the card still has: where they lie
        r.call("tnop", dump=(txb(at), len(f)), want=f, name="the frame in the card's buffer %d" % (at & 255))
        r.call("tnop", dump=(TD + 12 * (at & 255), 12), want=struct.pack("<III", len(f) << 16 | 0x7fc0, txb(at), 0), name="descriptor %d" % (at & 255))
    r.call("tnop", dump=(shr("TXLOCK"), 4), want=bytes(4), name="TXLOCK at the end")
    r.call("tnop", dump=(RB, 4), want=struct.pack("<I", len(come)), name="frames that came in while we waited: in the ring")
    r.call("tnop", dump=(RC, 4), want=struct.pack("<I", ra + len(come)), name="RDMA's consumer index")
    for j, f in enumerate(come):
        r.call("tnop", dump=(RB + (j + 1) * 2048, 4), want=struct.pack("<I", f.len), name="its length")
        r.call("tnop", dump=(RB + (j + 1) * 2048 + 16, f.len), want=f[:f.len], name="a frame that came in while we waited")
    r.call("tnop", dump=(mlog, 4 * len(cmds) + 4), want=struct.pack("<%dI" % len(cmds), *[c | 1 << 29 for c in cmds]) + bytes(4),
           name="mdio: the commands as the PHY got them (START_BUSY)")
    bad += r.run(cpu="max", qemu=["-smp", "2"], timeout=120)
    for j, c, v in answers:
        if reg(r, j)[0] & 0xffff != v or reg(r, j)[0] >> 29 & 1 or reg(r, j)[4] != G or not kept(r, j):
            fail("mdio %#x: w0 = %#x, to say %#x" % (c, reg(r, j)[0], v))
    for j, f, at in sends:
        if reg(r, j)[0] or reg(r, j)[1] != TXF or not kept(r, j, but=(19,)):
            fail("txbuf and txgo, frame at %#x: %d registers not kept; its place %#x" % (at, reg(r, j)[0], reg(r, j)[1]))
    # Two processors send at once, each from memory of its own (test/drv.s: tgtwo)
    r, N, at0, X2 = Run(), 120, 0xff90, 0x46000000
    for at_, b_ in ((shr("TXLOCK"), bytes(4)), (TXV, bytes(8)), (RC, struct.pack("<I", 0x1234)), (RP, struct.pack("<I", 0x1234)),
                    (TC, struct.pack("<II", at0, at0)), (X2 + sym("CPUN"), struct.pack("<I", 1))):
        poke(r, at_, b_)
    descs()
    fr = [[os.urandom(random.choice((60, 1514, 61, 590, 42, 1513, 77, 342, 1, 16, 1536))) for _ in range(N)] for _ in range(2)]
    lists = [r.data(b"".join(struct.pack("<QQ", r.data(f), len(f)) for f in fs) + bytes(16)) for fs in fr]
    z, zb = r.space(64), bytearray(64)
    for o, v in ((16, r.space(2064) + 16), (24, r.space(0x4000) + 0x4000), (40, lists[1]), (48, X2)):
        struct.pack_into("<Q", zb, o, v)
    poke(r, z, bytes(zb))
    i = r.call("tgtwo", z, lists[0], dump=(z + 56, 8), want=bytes(8), name="the second processor: registers not kept by txbuf or txgo")
    r.call("tnop", dump=(TC, 8), want=struct.pack("<II", at0, at0 + 2 * N), name="TDMA's indices after two processors' frames")
    r.call("tnop", dump=(shr("TXLOCK"), 4), want=bytes(4), name="TXLOCK after two processors' frames")
    d = r.call("tnop", dump=(TD, 12 * 256), name="descriptors")
    b = r.call("tnop", dump=(txb(0), 2048 * 256), name="buffers")
    bad += r.run(cpu="max", qemu=["-smp", "2"], timeout=120)
    if r.res[i][0]: fail("two at once: the first processor: %d registers not kept by txbuf or txgo" % r.res[i][0])
    nx = [0, 0]                          # each one's next: its frames are in the ring in its order, among the other's
    for k in range(at0, at0 + 2 * N):
        ln, where, hi = struct.unpack_from("<III", r.res[d][2], 12 * (k & 255))
        got = r.res[b][2][2048 * (k & 255):][:ln >> 16]
        who = [c for c in (0, 1) if nx[c] < N and fr[c][nx[c]] == got]
        if not who or ln & 0xffff != 0x7fc0 or where != txb(k) or hi:
            fail("two at once: the frame at %#x is neither one's next (%d bytes; descriptor %#x, %#x; they are at %s)" % (k, ln >> 16, ln, where, nx))
            break
        nx[who[0]] += 1
    # `nicinit` as a whole, with the second processor as the PHY, and as the firmware where it makes `nicinit` wait (tgcard)
    r, MB, checks = Run(), sym("MBOX"), []
    poke(r, G + sym("MDIO_CMD"), bytes(4))
    runs, said, asked = [], [], []
    for k in range(8):                   # what the PHY says was agreed (auxiliary status, bits 8-10): each of the eight
        blk, mac, ext = 0x47000000 + (k << 21), os.urandom(6) + bytes(2), random.getrandbits(32)
        if k == 7: blk = blk8(X26)       # (the last: the block where a real start has it, for x26 = X26)
        rp, tc = random.getrandbits(32), random.getrandbits(16) << 16 | 0x1100 + k
        a1, a2, aux = random.getrandbits(16), random.getrandbits(16), random.getrandbits(16) & ~0x700 | k << 8
        link = [[0x7949, 0x794d, 0x7969, 0x796d], [0x796d], [0x0004, 0x0020, 0xffdb, 0x0024]][k % 3]     # LSTATUS 4, ANEGCOMPLETE 0x20
        said += [a1, a2] + link + [aux]
        asked += [0x04387007, 0x08380000, 0x04388107 | a1, 0x043c0c00, 0x083c0000, 0x043c8c00 | a2 & 0x1ff,
                  0x042d0007, 0x042e003c, 0x042d4007, 0x042e0000, 0x04201200] + [0x08210000] * len(link) + [0x08390000]
        runs.append((k, blk, mac, ext, rp, tc, aux))
    mlog = r.space(4 * len(asked) + 4)
    z, zb = r.space(160), bytearray(160)
    for o, v in ((16, r.space(2064) + 16), (24, r.space(0x4000) + 0x4000), (40, TC), (48, RP), (56, TD), (64, G + sym("MDIO_CMD")),
                 (72, r.data(struct.pack("<%dH" % len(said), *said))), (80, mlog), (88, r.space(16)), (96, r.space(16)), (136, MB),
                 (144, r.data(b"".join(q[2] for q in runs if q[0] & 1)))):
        struct.pack_into("<Q", zb, o, v)
    poke(r, z, bytes(zb))
    r.call("tgon", z)
    for k, blk, mac, ext, rp, tc, aux in runs:
        r.call("tfill", G, G + 0x6000, PAT)                      # (in which START_BUSY is off)
        poke(r, blk, bytes(20) + (bytes(8) if k & 1 else mac) + bytes(4))    # the block, zeroed (and what the firmware has answered)
        box = ((MB + 0x20, 0), (MB, 0x5a5a5a5a), (MB + 0x18, 0xc0000000)) if k & 1 else ((MB + 0x20, 0x5a5a5a5a), (MB, blk | 0xc0000008), (MB + 0x18, 0))
        for at_, v in ((RP, rp), (TC, tc), (G + sym("EXT_RGMII_OOB_CTRL"), ext)) + box:     # (the mailbox: its status last, and `nicinit`
            poke(r, at_, struct.pack("<I", v))                                              # at once: tgcard is full for a while only)
        _, j = regs(r, "nicinit", s={19: blk})
        d = r.call("tnop", dump=(G, 0x6000), name="the card's registers")
        r.call("tnop", dump=(bss("MAC"), 8), want=mac, name="nicinit: MAC")
        r.call("tnop", dump=(blk, 32), want=struct.pack("<5I", 32, 0, 0x00010003, 8, 0) + mac + bytes(4), name="nicinit: its message to the firmware")
        r.call("tnop", dump=(MB + 0x20, 4), want=struct.pack("<I", blk | 0xc0000008), name="nicinit: the mailbox: where the message is, and channel 8")
        def look(k=k, blk=blk, mac=mac, ext=ext, rp=rp, tc=tc, aux=aux, j=j, d=d):
            now = dict(seq1 + seq2)
            # (the card's two counts: `nicinit` writes 0 and goes by what it reads back. These registers are RAM, which
            # takes the 0: all four are 0, with the pointers. A card that keeps its counts: pi4lab's ring-regs=sticky.)
            now.update({sym("RDMA") + sym("DMA_PROD_INDEX_R"): 0, sym("RDMA") + sym("DMA_CONS_INDEX_R"): 0,
                        sym("TDMA") + sym("DMA_CONS_INDEX_T"): 0, sym("TDMA") + sym("DMA_PROD_INDEX_T"): 0,
                        sym("UMAC_MAC0"): int.from_bytes(mac[:4], "big"), sym("UMAC_MAC1"): int.from_bytes(mac[4:6], "big"),
                        sym("MDIO_CMD"): 0x08390000 | aux, sym("EXT_RGMII_OOB_CTRL"): (ext | 0x70) & ~0x10020,
                        sym("UMAC_CMD"): k // 3 << 2 | 0x13})
            for i in range(256):
                now.update({sym("RDMA") + 12 * i: 0x08008000, sym("RDMA") + 12 * i + 4: blk + 2048 * i, sym("RDMA") + 12 * i + 8: 0,
                            sym("TDMA") + 12 * i: 0, sym("TDMA") + 12 * i + 4: blk + 0x80000 + 2048 * i, sym("TDMA") + 12 * i + 8: 0})
            got = struct.unpack("<%dI" % 0x1800, r.res[d][2])
            wrong = [(4 * i, got[i]) for i in range(0x1800) if got[i] != now.get(4 * i, PAT & 0xffffffff)]
            if wrong or reg(r, j)[19] != blk + 0x80000 or not kept(r, j, but=(19,)):
                fail("nicinit %d: registers %s (to be %s); x19 = %#x" % (k, ["%#x = %#x" % w for w in wrong[:6]],
                                                                        ["%#x" % now.get(w[0], PAT & 0xffffffff) for w in wrong[:6]], reg(r, j)[19]))
        checks.append(look)
    f = os.urandom(1514)                 # And a frame after the last, with x26 as that start has it: `txgo`, which asks no
    poke(r, TXF, f)                      # descriptor, puts it where `nicinit` has told the card that its buffer is
    poke(r, X26, bytes(4))
    regs(r, "tx26", 0, 0, len(f), 0, 0, X26, sym("vtxgo"))
    tc = 0                               # (where `nicinit` has left the counts: see above)
    r.call("tnop", dump=(TD + 12 * (tc & 255), 12), want=struct.pack("<III", len(f) << 16 | 0x7fc0, txb(tc, blk), 0),
           name="nicinit, then txgo: the descriptor: the frame's length, and its buffer as nicinit named it")
    r.call("tnop", dump=(txb(tc, blk), len(f)), want=f, name="nicinit, then txgo: the frame in the buffer that nicinit's descriptor names")
    r.call("tnop", dump=(TC, 8), want=struct.pack("<II", tc, u32(tc + 1)), name="nicinit, then txgo: TDMA's two indices")
    r.call("tnop", dump=(X26, 4), want=bytes(4), name="nicinit, then txgo: TXLOCK")
    r.call("tgoff", z)
    r.call("tnop", dump=(mlog, 4 * len(asked) + 4), want=struct.pack("<%dI" % len(asked), *[c | 1 << 29 for c in asked]) + bytes(4),
           name="nicinit: what it asked the PHY and told it, in order")
    bad += r.run(cpu="max", qemu=["-smp", "2"], timeout=120)
    for c in checks: c()
    want = {"take", "full", ("cut", 1518), ("cut", 1520), ("drop", 0, 1521), ("drop", 0, 1), ("drop", 16, 202)}
    if not want <= seen or (hasdh and "udp" not in seen) or (has6 and "v6" not in seen):
        fail("the test's own: of %s only %s" % (want, seen))
    return bad
test_genet.need = "gtab"

def test_mon():
    """What port 80 shows of the machine (make MON=1: mon.s, `respond`, the numbers at MONV).
    `mon`, on the first processor, takes every processor's counts as they are (four here:
    each one's naps, the sums of their handshakes and of their requests, its own lost
    frames), once in a second, and not again within it. In the Pi's image it takes the
    temperature and the throttling from the firmware's answer to the question before and
    asks again (the mailbox and the message are RAM here, and this is the firmware): two
    tags in 48 bytes, and where they lie, as the firmware sees memory, on channel 8; from
    an empty mailbox it takes nothing, into a full one it asks nothing. `respond` then
    writes port 80's answer as the image has it, the numbers in hex over the end of its
    last line, touches nothing around it, and says where the answer ends."""
    r, bad = Run(), 0
    def fail(what):
        nonlocal bad
        bad += 1; print("FAIL mon:", what)
    W, MV, pi = sym("MONW"), SHR + sym("MONV"), not sym("VIRT")
    UP, MSG, MB = SHR + sym("M_UP"), BSS + 0x900000, sym("MBOX") if pi else 0
    seen = lambda at, n: r.call("clock", dump=(at, n))           # (`clock` changes nothing we look at)
    for i in range(4):
        poke(r, BSS + i * sym("CPUBSS") + sym("MONC"), struct.pack("<4I", 1000 * i + 1, 100 * i + 2, 10 * i + 3, 7 + i))
    poke(r, SHR + sym("NCPU"), struct.pack("<3I", 3, 3, 4))      # NCPU, NCPUM, NCPUA
    poke(r, UP, b"\xff" * 4)                                     # (another second than this one)
    question = struct.pack("<12I", 48, 0, 0x30006, 8, 0, 0, 0, 0x30046, 4, 0, 0, 0)
    answer = lambda t, f: struct.pack("<12I", 48, 1 << 31, 0x30006, 8, 1 << 31 | 8, 0, t, 0x30046, 4, 1 << 31 | 4, f, 0)
    told = struct.pack("<I", (MSG | 0xc0000008) & 0xffffffff)
    if pi: poke(r, MSG, answer(48312, 0x50005))                  # (the mailbox's status is 0: an answer, and room)
    first = r.call("mon", dump=(MV, 4 * W))
    if pi:
        asked = [(seen(MSG, 48), question), (seen(MB + 0x20, 4), told)]
        poke(r, MB + 0x20, bytes(4))
        poke(r, MSG, answer(99999, 0xf000f))
    poke(r, BSS + sym("MONC"), struct.pack("<4I", 9, 9, 9, 9))
    again = r.call("mon", dump=(MV, 4 * W))                      # within the same second: nothing
    if pi:
        asked.append((seen(MB + 0x20, 4), bytes(4)))
        poke(r, UP, b"\xff" * 4)
        poke(r, MB + 0x18, struct.pack("<I", 1 << 30))           # the next second, the mailbox empty:
        empty = r.call("mon", dump=(MV, 4 * W))                  # nothing taken, and it asks
        asked += [(seen(MSG, 48), question), (seen(MB + 0x20, 4), told)]
        poke(r, MB + 0x20, bytes(4))
        poke(r, UP, b"\xff" * 4)
        poke(r, MSG, answer(51000, 2))
        poke(r, MB + 0x18, struct.pack("<I", 1 << 31))           # and the next, full: taken, not asked
        full = r.call("mon", dump=(MV, 4 * W))
        asked.append((seen(MB + 0x20, 4), bytes(4)))
    page = open(build + "/page80.bin", "rb").read()
    now = seen(MV, 4 * W)
    buf = r.data(b"\xa5" * (len(page) + 32))
    said = r.call("respond", buf + 16, dump=(buf, len(page) + 32))
    bad += r.run()
    v = lambda c: struct.unpack("<%dI" % W, r.res[c][2])
    sums = (1, 1001, 2001, 3001, 2 + 102 + 202 + 302, 3 + 13 + 23 + 33, 7)
    want = (4, 0) + ((48312, 0x50005) if pi else (0, 0)) + sums
    if v(first) != want: fail("the numbers %s, not %s" % (v(first), want))
    if v(again) != want: fail("made anew within the second: %s" % (v(again),))
    if pi:
        sums = (9,) + sums[1:4] + (9 + 102 + 202 + 302, 9 + 13 + 23 + 33, 9)
        if v(empty) != (4, 0, 48312, 0x50005) + sums: fail("an empty mailbox, and the numbers are %s" % (v(empty),))
        if v(full) != (4, 0, 51000, 2) + sums: fail("a full mailbox, and the numbers are %s" % (v(full),))
        for (c, w), what in zip(asked, ("the question", "where it is said to lie", "a question within the second",
                                        "the question behind an empty mailbox", "where it lies, then",
                                        "a question into a full mailbox")):
            if r.res[c][2] != w: fail("%s: %s, not %s" % (what, r.res[c][2].hex(), w.hex()))
    if not page.endswith(mkimage.MONLINE): fail("the image's answer on port 80 has no line for the numbers")
    digits = "".join("%08x" % x for x in v(now)).encode()
    want = b"\xa5" * 16 + page[:-1 - len(digits)] + digits + b"\n" + b"\xa5" * 16
    if r.res[said][2] != want: fail("port 80 says\n  %r, not\n  %r" % (r.res[said][2][-150:], want[-150:]))
    if r.res[said][0] != buf + 16 + len(page): fail("`respond` ends at %x, not %x" % (r.res[said][0], buf + 16 + len(page)))
    return bad
test_mon.need = "mon"

if __name__ == "__main__":
    which = sys.argv[2:] or [n[5:] for n in list(globals()) if n.startswith("test_")]
    fail = 0
    for n in which:
        need = getattr(globals()["test_" + n], "need", None)     # (test_x.need = "routine": only
        if need and need not in SYM:                             # in an image that has it)
            print("--   %s (not in this image)" % n)
            continue
        bad = globals()["test_" + n]()
        print("%s %s" % ("FAIL" if bad else "ok  ", n))
        fail += bad
    sys.exit(1 if fail else 0)
