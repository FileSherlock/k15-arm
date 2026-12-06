"""bench.py [BUILD]: instructions the hot routines take, counted by QEMU (-icount shift=0 with
-cpu max: the counter `tcnt` reads goes up by one for each). BUILD: a TEST=1 image (default
build-test, as `make test` makes it); `make bench`. Lower is faster; the Pi's cycles differ."""
import os, sys
build = sys.argv[1] if len(sys.argv) > 1 else "build-test"
sys.argv[1:] = [build]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unit as U

r = U.Run()
cnt = {}
def counted(name, fn, *x, **kw):
    a = r.call("tcnt")
    r.call(fn, *x, **kw)
    cnt.setdefault(name, []).append((a, r.call("tcnt")))

base = r.space(64)
for _ in range(4): counted("(nothing)", "tnop")
for _ in range(4):
    r.call("copy", U.bss("E"), r.data(os.urandom(32)), 32)
    counted("xdh", "xdh", base, r.data(os.urandom(32)))
for _ in range(64): counted("stock", "stock")
for _ in range(4): counted("sign", "sign", 0, r.data(os.urandom(32)))
for n in (64, 1024):
    counted("sha256 %d" % n, "sha256", base, r.data(os.urandom(n)), n)
kiv, big = r.data(os.urandom(44)), r.space(16384 + 64)
for n in (1024, 16384):
    m = r.data(os.urandom(n) + bytes(16))
    counted("seal %d" % n, "seal", big, m, n, 1, 23, s={19: kiv})
    counted("open %d" % n, "open", big, r.data(os.urandom(n + 16)), n, 1, s={19: kiv})
counted("csum 1460", "csum", 0, r.data(os.urandom(1460)), 1460)
# -- tcp: (more of tcp's entries here)
# -- tls: (more of tls's entries here)
# -- curves: (more of curves's entries here)
# -- crypto: (more of crypto's entries here)
kk = r.data(os.urandom(32))
for _ in range(3):
    counted("hmac 32", "hmac", base, r.data(os.urandom(32)), 32, s={19: kk})
    counted("keys", "keys", base, s={19: kk})
    counted("seal 32", "seal", big, r.data(os.urandom(32) + bytes(16)), 32, 1, 23, s={19: kiv})
    counted("open 32", "open", big, r.data(os.urandom(48)), 32, 1, s={19: kiv})
# -- net: (more of net's entries here)
# -- boot: (more of boot's entries here)
cl = U.tls_client(curve="X25519")
(t, rec), = U.records(U.tls_step(cl)[0])
ch = rec[5:]
r.call("tpart", 0, 0, 0, 0, 0, 0, 0, U.sym("secrets"))
for _ in range(3):
    slot = r.data(bytes(U.sym("TSLOT")) + b"\xa5" * 32)
    counted("handshake", "handshake", 0, r.data(ch + bytes(320)), len(ch), s={24: slot})
if r.run(cpu="max", more=("-icount", "shift=0")): sys.exit("bench: a call went wrong")
nop = min(r.res[b][0] - r.res[a][0] for a, b in cnt["(nothing)"])
print("%-14s %10s %10s" % ("routine", "insns", "per byte"))
for name, l in cnt.items():
    if name == "(nothing)": continue
    took = sorted(r.res[b][0] - r.res[a][0] - nop for a, b in l)
    n = int(name.split()[-1]) if name[-1].isdigit() else 0
    print("%-14s %10d %10s" % (name, took[len(took) // 2], "%.2f" % (took[len(took) // 2] / n) if n else ""))
