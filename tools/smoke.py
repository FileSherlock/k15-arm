#!/usr/bin/env python3
"""smoke.py [HOST [PORT [PORT80]]]: a running image answers as it was built to. By default
127.0.0.1 8443 8080: where tools/run.sh has the guest's ports 443 and 80.

What must come back is what k15's tools/pack.py wrote down when the image was made: every
path's status, its headers in their order, its body's length and hash ($B/site.json), and
what port 80 says ($B/page80.bin). The front page and the site's largest file are also
compared byte for byte with the files of the folder ($B/site.conf has its name). Port 443
must speak TLS 1.3, with a chain that $B/ca.pem vouches for (empty: a real certificate,
the system's roots do) for the name in $B/name: the certificate's, and the Host we ask for.

Environment: B (the image's build directory, default build-virt), T (seconds to wait for
an answer, default 10). The site of www/ is one small page: no ETag, nothing compressed,
nothing large, and the checks of those say "--". k15's test site has it all:
    python3 -B ../k15/tools/mksite.py build-virt/www 1 && SITE=build-virt/www tools/run.sh
"""
import gzip
import hashlib
import http.client
import json
import os
import re
import socket
import ssl
import sys
from contextlib import closing
from urllib.parse import unquote

if any(a.startswith("-") for a in sys.argv[1:]):
    sys.exit(__doc__)
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
B = os.path.join(ROOT, os.environ.get("B", "build-virt"))
T = float(os.environ.get("T", "10"))
HOST, PORT, PORT80 = (sys.argv[1:] + ["127.0.0.1", "8443", "8080"][len(sys.argv) - 1:])[:3]


def read(name):
    return open(os.path.join(B, name), "rb").read()


SITE = json.loads(read("site.json"))
PATHS = SITE["paths"]
NAME = read("name").decode()
FOLDER = os.path.join(ROOT, read("site.conf").decode().split("\n")[0])
EMPTY = (0, hashlib.sha256(b"").hexdigest())
CTX = ssl.create_default_context(cafile=os.path.join(B, "ca.pem") if read("ca.pem") else None)
CTX.minimum_version = ssl.TLSVersion.TLSv1_3
# (Python >= 3.13 asks for an authority key identifier, which gen.py's smallest leaf has not)
CTX.verify_flags &= ~ssl.VERIFY_X509_STRICT


class Skip(Exception):
    """The site has nothing to check this with."""


class Tls(http.client.HTTPSConnection):
    """A connection to HOST:PORT that asks for NAME there: the certificate must be NAME's."""

    def __init__(self):
        super().__init__(NAME, int(PORT), timeout=T, context=CTX)

    def connect(self):
        self.sock = CTX.wrap_socket(socket.create_connection((HOST, int(PORT)), T), server_hostname=NAME)


def ask(conn, method, path, **headers):
    """One request on a connection: (status, headers in their order, body)."""
    conn.request(method, path, headers={k.replace("_", "-"): v for k, v in headers.items()})
    r = conn.getresponse()
    return r.status, r.getheaders(), r.read()


def get(path, method="GET", **headers):
    """One request on a TLS connection of its own."""
    with closing(Tls()) as conn:
        return ask(conn, method, path, **headers)


def head(text):
    """A response's head as pack.py wrote it: the status, and the headers in their order."""
    line, *rest = text.split("\r\n")[:-2]
    return int(line.split()[1]), [tuple(h.split(": ", 1)) for h in rest]


def said(entry):
    """What site.json says of a response: status, headers, the body's length and hash."""
    return head(entry["head"]) + (entry["length"], entry["sha256"])


def same(answer, want):
    """What came back must be that. Returns the body."""
    status, headers, body = answer
    have = (status, headers, len(body), hashlib.sha256(body).hexdigest())
    assert have == want, "\n  got  %s\n  want %s" % (have, want)
    return body


def file(path):
    """The file of the folder that a path is served from."""
    rel = unquote(path)[1:]
    return open(os.path.join(FOLDER, rel + "index.html" * (rel == "" or rel.endswith("/"))), "rb").read()


def form(coding):
    """A path that has this form (plain: with an ETag; gzip, br: packed that way), and what
    site.json says of the form."""
    for path, entry in PATHS.items():
        if coding in entry.get("forms", {}):
            return path, entry["forms"][coding]
    raise Skip("no file of this site has " + ("an ETag" if coding == "plain" else "a form packed with " + coding))


def port80():
    """port 80 says what it was packed to say (an image made with MON=1: and its numbers, where the zeros for them are)"""
    raw = read("page80.bin")
    cut = raw.index(b"\r\n\r\n") + 4
    with closing(http.client.HTTPConnection(HOST, int(PORT80), timeout=T)) as conn:
        answer = ask(conn, "GET", "/")
    zeros = re.search(rb"k15 0{128}\n\Z", raw)
    said = re.search(rb"[0-9a-f]{128}\n\Z", answer[2]) if zeros else None
    if said:                                    # (tools/mon.py says which number is which)
        n = [int(said.group()[40 + 8 * i:48 + 8 * i], 16) for i in range(2)]
        assert 1 <= n[0] <= 4 and n[1] < 1 << 31, "the machine's numbers: %d processors, up %d s" % tuple(n)
        answer = answer[:2] + (answer[2][:said.start()] + b"0" * 128 + b"\n",)
    assert answer == head(raw[:cut].decode("latin-1")) + (raw[cut:],), "\n  got  %s\n  want %s" % (answer, raw)
    return "%d, %d bytes%s" % (answer[0], len(answer[2]), said and ", %d processors, up %d s" % tuple(n) or "")


def front():
    """GET / over TLS 1.3, chain and name verified: 200 and index.html's bytes"""
    with closing(Tls()) as conn:
        body = same(ask(conn, "GET", "/"), said(PATHS["/"]))
        note = "%s, %s, as %s" % (conn.sock.version(), conn.sock.cipher()[0], NAME)
    assert PATHS["/"]["status"] == 200 and body == file("/"), "not the folder's index.html"
    return note


def head_only():
    """HEAD /: the same head, and no body"""
    same(get("/", "HEAD"), head(PATHS["/"]["head"]) + EMPTY)
    # (http.client would not notice a body behind it: once more, by hand, byte for byte)
    want, got = PATHS["/"]["head"].encode("latin-1"), b""
    with CTX.wrap_socket(socket.create_connection((HOST, int(PORT)), T), server_hostname=NAME) as tls:
        tls.sendall(b"HEAD / HTTP/1.1\r\nHost: " + NAME.encode() + b"\r\n\r\n")
        while len(got) < len(want) and (more := tls.recv(len(want) - len(got))):
            got += more
        tls.settimeout(0.5)
        try:
            got += tls.recv(1)
        except socket.timeout:              # (nothing more comes: as it must be)
            pass
    assert got == want, "\n  got  %s\n  want %s" % (got, want)


def unknown():
    """a path the site has not: 404"""
    assert "/no/such.file" not in PATHS and SITE["not_found"]["head"].split()[1] == "404"
    same(get("/no/such.file"), said(SITE["not_found"]))


def not_modified():
    """If-None-Match with a file's ETag: 304"""
    path, plain = form("plain")
    same(get(path, If_None_Match=plain["etag"]), head(plain["not_modified"]) + EMPTY)
    return path


def packed():
    """Accept-Encoding: br, gzip: the form that was packed that way"""
    done = []
    for coding in ("br", "gzip"):
        try:
            path, entry = form(coding)
        except Skip:
            continue
        body = same(get(path, Accept_Encoding=coding), said(entry))
        assert coding != "gzip" or gzip.decompress(body) == file(path), "gzip's form is not the file"
        done.append("%s: %s, %d bytes for %d" % (coding, path, len(body), PATHS[path]["length"]))
    if not done:
        raise Skip("no file of this site is packed compressed")
    return "; ".join(done)


def largest():
    """the site's largest file, whole, byte for byte"""
    path = max((p for p in PATHS if PATHS[p]["status"] == 200), key=lambda p: PATHS[p]["length"])
    assert same(get(path), said(PATHS[path])) == file(path), "not the folder's file"
    return "%s, %d bytes" % (path, PATHS[path]["length"])


def kept():
    """two requests on one connection"""
    path = max(PATHS, key=lambda p: PATHS[p]["length"])
    with closing(Tls()) as conn:
        same(ask(conn, "GET", "/"), said(PATHS["/"]))
        sock = conn.sock
        same(ask(conn, "GET", path), said(PATHS[path]))
        assert sock is not None and conn.sock is sock, "the connection was not kept"
    return "/, then " + path


if __name__ == "__main__":
    failed = 0
    for check in (port80, front, head_only, unknown, not_modified, packed, largest, kept):
        try:
            mark, note = "ok  ", check()
        except Skip as e:
            mark, note = "--  ", str(e)
        except Exception as e:
            mark, note, failed = "FAIL", "%s: %s" % (type(e).__name__, e), failed + 1
        print("%s %s%s" % (mark, check.__doc__, " (%s)" % note if note else ""))
    sys.exit(1 if failed else 0)
