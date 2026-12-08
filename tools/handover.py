#!/usr/bin/env python3
"""handover.py TARGET [ROUNDS [KEEPERS [NEW]]]: slots changing hands between processors, by
real clients, against an image built with CAP=32 IDLE=1 (32 slots a table; "long quiet" is
two minutes). On a real machine: tools/hzload.sh handover. In QEMU:
    make PLAT=virt B=build-ho IP=10.0.2.15 CAP=32 IDLE=1 SITE=www
    SMP=4 B=build-ho unshare -Urn tools/tap.sh python3 tools/handover.py 10.0.2.15 1
(tools/racetest.sh stops the timer at the very point; this is the whole of it, unhelped.)

KEEPERS connections fetch the page and go quiet for QUIET seconds (135); then, at one
instant, each of them asks again while NEW fresh clients come for the same slots. A keeper
is either served what it asked for or finds its connection gone; a new client is served or
gets no slot. What must never be: a body that is not the page, or a record that does not
open (another connection's key or numbers). B: where name and ca.pem are (default b, or
the build directory; an empty ca.pem: a real certificate); the page is www/index.html,
from where this is run."""
import os, socket, ssl, sys, threading, time

T = sys.argv[1]
ROUNDS, KEEP, NEW = (int(a) for a in (sys.argv[2:] + ["4", "32", "96"][len(sys.argv) - 2:])[:3])
B = os.environ.get("B", "b")
NAME = open(B + "/name").read().strip()
PAGE = open("www/index.html", "rb").read()
CTX = ssl.create_default_context(cafile=B + "/ca.pem" if os.path.getsize(B + "/ca.pem") else None)
CTX.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)      # (the test CA has no key identifiers)
REQ = b"GET / HTTP/1.1\r\nHost: " + NAME.encode() + b"\r\n\r\n"
QUIET = float(os.environ.get("QUIET", "135"))


def fetch(s):
    """The page over s: "ok", "gone" (reset, closed, timed out), or "BAD ..." (never)."""
    try:
        s.sendall(REQ)
        got = b""
        while b"\r\n\r\n" not in got or len(got.split(b"\r\n\r\n", 1)[1]) < len(PAGE):
            d = s.recv(65536)
            if not d: return "gone"
            got += d
        head, body = got.split(b"\r\n\r\n", 1)
        if not head.startswith(b"HTTP/1.1 200") or body != PAGE: return "BAD body %r" % got[:80]
        return "ok"
    except ssl.SSLError as x:
        r = (x.reason or str(x)).upper()
        return ("BAD record " + r) if ("MAC" in r or "DECRYPT" in r) else "gone"
    except OSError:
        return "gone"


def connect(timeout=8):
    try:
        s = socket.create_connection((T, 443), timeout=timeout)
        return CTX.wrap_socket(s, server_hostname=NAME)
    except ssl.SSLError as x:
        r = (x.reason or str(x)).upper()
        return ("BAD record " + r) if ("MAC" in r or "DECRYPT" in r) else None
    except OSError:
        return None


bad = 0
for rnd in range(ROUNDS):
    keep = []
    for i in range(KEEP * 3):                       # (a full table refuses: try until KEEP are in)
        s = connect()
        if isinstance(s, ssl.SSLSocket) and fetch(s) == "ok": keep.append(s)
        if len(keep) == KEEP: break
    time.sleep(QUIET)
    res, go = {}, threading.Barrier(len(keep) + NEW)

    def old(i, s):
        go.wait()
        time.sleep((i % 8) * 0.0005)
        res["k%d" % i] = fetch(s)

    def new(i):
        go.wait()
        time.sleep((i % 8) * 0.0005)
        s = connect()
        res["n%d" % i] = "none" if s is None else s if isinstance(s, str) else fetch(s)
        if isinstance(s, ssl.SSLSocket): s.close()

    th = [threading.Thread(target=old, args=(i, s)) for i, s in enumerate(keep)] + \
         [threading.Thread(target=new, args=(i,)) for i in range(NEW)]
    for t in th: t.start()
    for t in th: t.join()
    for s in keep:
        try: s.close()
        except OSError: pass
    k = [v for n, v in res.items() if n[0] == "k"]
    n = [v for n, v in res.items() if n[0] == "n"]
    wrong = [v for v in res.values() if v.startswith("BAD")]
    bad += len(wrong)
    print("round %d: %d keepers: %d served, %d gone; %d new: %d served, %d without a slot; wrong: %s" % (
        rnd + 1, len(k), k.count("ok"), k.count("gone"), len(n), n.count("ok"), n.count("none") + n.count("gone"),
        wrong or "none"), flush=True)
    time.sleep(3)
    s = connect()
    alive = isinstance(s, ssl.SSLSocket) and fetch(s) == "ok"
    if not alive:
        time.sleep(QUIET)                           # (the table may be full of the last round's)
        s = connect()
        alive = isinstance(s, ssl.SSLSocket) and fetch(s) == "ok"
    if not alive: bad += 1; print("  the server no longer serves", flush=True)
    if isinstance(s, ssl.SSLSocket): s.close()
print("handover: %s" % ("FAILED" if bad else "ok"))
sys.exit(1 if bad else 0)
