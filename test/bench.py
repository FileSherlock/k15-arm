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
def counted(name, fn, *x, less=0, **kw):
    a = r.call("tcnt")
    r.call(fn, *x, **kw)
    cnt.setdefault(name, []).append((a, r.call("tcnt"), less))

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
sb, tab = U.site()
get = (b"GET /index.html HTTP/1.1\r\nHost: k15\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101"
       b" Firefox/128.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language:"
       b" en-US,en;q=0.5\r\nAccept-Encoding: gzip, deflate, br, zstd\r\nConnection: keep-alive\r\n\r\n")
for _ in range(3):                       # (a browser's GET, to a slot that has sent all it had)
    b = U.slot(AS=0, FLG=0, ST=5, SR=7)
    b = U.slot(b, ACK=U.geom(tab, b)[4])
    rec = U.tlsrec(b[U.sym("C_KIV") + 44:U.sym("C_KIV") + 88], 4, get)
    counted("record GET", "record", 0, r.data(rec + bytes(32)), 0, len(rec), s={24: r.data(b)})
# -- curves: (more of curves's entries here)
# -- crypto: (more of crypto's entries here)
kk = r.data(os.urandom(32))
for _ in range(3):
    counted("hmac 32", "hmac", base, r.data(os.urandom(32)), 32, s={19: kk})
    counted("keys", "keys", base, s={19: kk})
    counted("seal 32", "seal", big, r.data(os.urandom(32) + bytes(16)), 32, 1, 23, s={19: kiv})
    counted("open 32", "open", big, r.data(os.urandom(48)), 32, 1, s={19: kiv})
# -- net: (more of net's entries here)
import struct
U.poke(r, U.bss("MAC"), os.urandom(6))
fa = r.space(2048 * 4)
def sent_to(): U.poke(r, U.TXV, struct.pack("<Q", fa))     # (test/drv.s: where `txbuf` puts frames)
for n in (0, 1440):                                           # a bare ack; a full segment
    for _ in range(3):
        U.frame_came(r)
        sent_to()
        counted("tcp_seg %d" % n if n else "tcp_seg (ack)", "tcp_seg", 1, r.data(os.urandom(n + 8)), n, 2, 0x10)
sb, tab = U.site()
a = max(range(len(tab)), key=lambda k: tab[k][1])            # the longest response, in segments of 1440
assert tab[a][1] > 3 * 1440
for k in range(3):
    sl = r.data(U.slot(FLG=3 << 2, AS=a, RS=0, SND=0, FL2=0, SR=0))
    r.call("geom", s={24: sl})
    sent_to()
    counted("sendseg 1440", "sendseg", 0, 0, 0, 0, 1440 * k, s={24: sl})
if U.TSO:                                                     # where the card cuts: 45 such records as one frame
    q, blob = r.space(0x1000), r.data(os.urandom(45 * 1418 + 16))
    U.poke(r, U.bss("VTX"), struct.pack("<Q", q))             # (a queue with nothing in it: no wait for a buffer)
    for k in range(3):
        sl = r.data(U.slot(FLG=3 << 2, RS=0, SND=0, FL2=0, SR=0))
        U.poke(r, U.bss("TXM"), struct.pack("<6I", 1440, 1418, 45 * 1418, 45, 45 * 1440, 45 * 1440))   # (TXM to TXLIM)
        U.poke(r, U.bss("TXBLOB"), struct.pack("<Q", blob))
        sent_to()
        counted("sendrun 64800", "sendrun", 1, 0, 0, 0, 0, s={24: sl})
U.table_setup(r)
U.poke(r, U.bss("HKS"), os.urandom(176))
for k in range(3):                                            # a new client: every slot of its two buckets
    U.poke(r, U.bss("FR_OFF"), U.tcp_frame(os.urandom(4), 1000 + k))
    counted("find (new)", "find")
env = U.table_env()
hks = os.urandom(176)
U.poke(r, U.bss("HKS"), hks)
c = U.Conns(env, hks, env["TT+8"], env["PT+8"])
for k in range(3):                                            # a known one: in the last slot of its bucket
    fr = U.tcp_frame(os.urandom(4), 2000 + k)
    h, found, at, q = c.find(fr)
    U.poke(r, at, fr[26:30] + fr[34:36])
    U.poke(r, U.bss("FR_OFF"), fr)
    counted("find", "find")
for k in range(3): counted("tidle", "tidle")                 # a tick's look at the SYNs of late: none
U.poke(r, U.bss("TNOW"), struct.pack("<I", 1000))
U.poke(r, U.bss("TQH"), struct.pack("<II", 0, 1))            # one connection waits, and is not due yet
ent = bytearray(os.urandom(64))
ent[U.sym("T_TIME"):U.sym("T_TIME") + 4], ent[U.sym("T_RTO")], ent[U.sym("T_VAIN")] = struct.pack("<I", 1000), 255, 0
U.poke(r, env["TQB"], bytes(ent))
for k in range(3): counted("tqrun (back)", "tqrun")          # (to the back of the queue)
sl = r.data(U.slot(FL2=0))
for k in range(3): counted("tarm", "tarm", s={24: sl})
# -- boot: (more of boot's entries here)
# virtio.s's drain (one frame, of 60 and of 1514 bytes, to our ring; then poll.s's ringn and
# ringd for it: test/drv.s's tring, which is the two and a mov), txbuf, txgo, txkick, on
# queues that are only memory (their used rings say NO_NOTIFY: the device is never told;
# N = 256).
import struct
rq, tq = 0x44000000, 0x44100000
def vq(at, used, avail, ring=b""):          # flags, idx (and entries) of a used ring; the avail idx
    r.call("copy", at, r.data(struct.pack("<HH", 1, used) + ring), 4 + len(ring))
    r.call("copy", at + 0xc02, r.data(struct.pack("<H", avail)), 2)
r.call("copy", U.bss("VRX"), r.data(struct.pack("<QI", rq, 2**32 - 256)), 12)
r.call("copy", U.bss("VTX"), r.data(struct.pack("<QIIQ", tq, 2**32 - 256, 0, tq + 0x80000)), 24)
for n in (60, 1514):
    for _ in range(4):
        vq(rq, 1, 256, struct.pack("<II", 5, n + 12))
        counted("drain %d" % n, "drain")
        counted("ringn, ringd", "tring")
U.poke(r, U.TXV, bytes(8))                                    # (the card's own `txbuf`, `txgo`, `txkick`: test/drv.s)
for _ in range(4):
    vq(tq, 0, 0)
    counted("txbuf", "txbuf")
    if U.TSO: counted("txgo", "tgo", 0, 0, 60, s={19: tq + 0x80000, 20: tq + 0x1000}, less=2)   # (`tgo`'s own two)
    else: counted("txgo", "txgo", 0, 0, 60, s={19: tq + 0x80000})
    counted("txkick", "txkick")
cl = U.tls_client(curve="X25519")
(t, rec), = U.records(U.tls_step(cl)[0])
ch = rec[5:]
r.call("tpart", 0, 0, 0, 0, 0, 0, 0, U.sym("secrets"))
for _ in range(3):
    slot = r.data(bytes(U.sym("TSLOT")) + b"\xa5" * 32)
    counted("handshake", "handshake", 0, r.data(ch + bytes(320)), len(ch), s={24: slot})
if r.run(cpu="max", more=("-icount", "shift=0")): sys.exit("bench: a call went wrong")
nop = min(r.res[b][0] - r.res[a][0] for a, b, _ in cnt["(nothing)"])
print("%-14s %10s %10s" % ("routine", "insns", "per byte"))
for name, l in cnt.items():
    if name == "(nothing)": continue
    took = sorted(r.res[b][0] - r.res[a][0] - nop - less for a, b, less in l)
    n = int(name.split()[-1]) if name[-1].isdigit() else 0
    print("%-14s %10d %10s" % (name, took[len(took) // 2], "%.2f" % (took[len(took) // 2] / n) if n else ""))
