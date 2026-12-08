#!/usr/bin/env python3
"""tsocheck.py [none]: does the card cut the image's frames into segments (TSO)? On a tap,
where QEMU's card offers that (its user network does not):
    unshare -Urn tools/tap.sh python3 tools/tsocheck.py        (B, PLAT, SMP...: tap.sh's)

The site's largest file is fetched over TLS, over IPv4 and, from an image that has an IPv6
address ($B/ip6), over IPv6; what comes must be what $B/site.json says of it. Meanwhile a
packet socket on the tap sees the guest's frames as the card got them, before anything of
the host's network has touched them. Where the card cuts, the response comes as frames
longer than 1514 bytes: as many records as 64 KiB hold, each a segment once cut. `none`:
not one frame may be longer (an image built with NOTSO=1). A card that cuts only one of
the two (QEMU='-global virtio-net-device.host_tso6=off' for tap.sh) fails the other's line.

The file must be many segments long: k15's test site has such
    python3 -B ../k15/tools/mksite.py build-virt/www 1 && make PLAT=virt B=build-virt SITE=build-virt/www
Environment: B (the image's build directory: tap.sh's), TAP (the interface, k2t), T (seconds
to wait for an answer, default 20), GET (another path than the largest file's).
"""
import hashlib
import http.client
import json
import os
import socket
import ssl
import sys
import threading
import time

if sys.argv[1:] not in ([], ["none"]):
    sys.exit(__doc__)
NONE = sys.argv[1:] == ["none"]
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
B = os.path.join(ROOT, os.environ.get("B", "build-virt"))
TAP, T = os.environ.get("TAP", "k2t"), float(os.environ.get("T", "20"))


def read(name):
    return open(os.path.join(B, name), "rb").read()


NAME = read("name").decode()
PATHS = {p: e for p, e in json.loads(read("site.json"))["paths"].items() if e["status"] == 200}
PATH = os.environ.get("GET") or max(PATHS, key=lambda p: PATHS[p]["length"])
CTX = ssl.create_default_context(cafile=os.path.join(B, "ca.pem") if read("ca.pem") else None)
CTX.minimum_version = ssl.TLSVersion.TLSv1_3
CTX.verify_flags &= ~ssl.VERIFY_X509_STRICT        # (as tools/smoke.py)

seen, lock = [], threading.Lock()                  # (IP version, frame length) of the guest's TCP frames from port 443


def listen(s):
    """Every frame that comes in on the tap: the guest sent it (the host's own are OUTGOING)."""
    while True:
        try:
            f, a = s.recvfrom(1 << 17)
        except OSError:
            return
        if a[2] == socket.PACKET_OUTGOING or len(f) < 54:
            continue
        kind, at = f[12:14], 0
        if kind == b"\x08\x00" and f[23] == 6:
            at = 14 + 4 * (f[14] & 15)
        elif kind == b"\x86\xdd" and f[20] == 6:
            at = 54
        if at and f[at:at + 2] == b"\x01\xbb":
            with lock:
                seen.append((4 if at < 54 else 6, len(f)))


def fetch(host):
    """The file from the guest at this address, checked; the frames it came in."""
    with lock:
        seen.clear()
    conn = http.client.HTTPSConnection(NAME, 443, timeout=T, context=CTX)
    conn.sock = CTX.wrap_socket(socket.create_connection((host, 443), T), server_hostname=NAME)
    conn.request("GET", PATH)
    r = conn.getresponse()
    body = r.read()
    conn.close()
    want = PATHS[PATH]
    assert (r.status, len(body), hashlib.sha256(body).hexdigest()) == (200, want["length"], want["sha256"]), \
        "%s from %s is not what site.json says" % (PATH, host)
    time.sleep(0.2)                                # (what the socket still holds of them)
    with lock:
        return [n for v, n in seen if v == (6 if ":" in host else 4)]


def main():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))      # (ETH_P_ALL)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
    s.bind((TAP, 0))
    threading.Thread(target=listen, args=(s,), daemon=True).start()
    hosts = [read("ip").decode().strip() or "10.0.2.15"]
    if read("ip6").strip():
        hosts.append(read("ip6").decode().strip())
    bad = 0
    for host in hosts:
        frames = fetch(host)
        long = [n for n in frames if n > 1514]
        ok = bool(frames) and (not long if NONE else bool(long))
        bad += not ok
        print("%-4s %s from %s: %d bytes in %d frames, %d of them longer than 1514 bytes (the longest: %d)" % (
            "ok" if ok else "FAIL", PATH, host, PATHS[PATH]["length"], len(frames), len(long), max(frames, default=0)))
    s.close()
    if PATHS[PATH]["length"] < 8 * 1440:
        sys.exit("FAIL: %s is too short to tell (see the header for a site that has a long one)" % PATH)
    if bad:
        sys.exit("FAIL: " + ("a frame was left for the card to cut" if NONE else "the card got no frame to cut"))
    print("ok   " + ("every frame is one segment: nothing for the card to cut" if NONE else "the card cuts the frames"))


main()
