#!/usr/bin/env python3
"""made.py OUT AS [ASFLAGS]: how the image in OUT was made, and what it is without its key.

Writes OUT/made (what `make` runs after tools/mkimage.py has made OUT/kernel8.img), in the
form of k15's tools/made.py: the commit, the assembler (AS, as make ran it) and what else
had a hand in it, the system (its variant, what the assembler was told, its hash: the same
as that of the system `make systems` ships for the variant, if nothing else was said), what
the descriptor says (no secret), the certificate chain's hash, how the site was packed (from
the environment, as k15's tools/pack.py had it), and three hashes of the image with the 32
bytes of its private key set to zero: of its system, of the site, of the whole.

An image holds its key, so nobody else can be given it; but everything else in it is made
of things anybody can have (the source, the certificate chain the server shows, the site),
and without the key it is the same bytes for whoever makes it (KEYLESS=1 make: gen.py makes
the image from the certificate alone). The system depends on nothing of the site, the
certificate or the address: make system with the defines below makes it again.
"""
import hashlib
import ipaddress
import os
import shutil
import subprocess
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import mkimage  # noqa: E402

out, assembler = sys.argv[1:3]
flags = sys.argv[3:]
defines = " ".join(f"--defsym {flags[i + 1]}" for i in range(len(flags) - 1) if flags[i] == "--defsym")
image = bytearray(open(f"{out}/kernel8.img", "rb").read())
system = open(f"{out}/system.bin", "rb").read()
site = open(f"{out}/site.bin", "rb").read()
sid, d = mkimage.verify(system, bytes(image))
at = len(system) + mkimage.D_KEY                 # where the key is: behind the descriptor
keyless = not any(image[at:at + 32])
image[at:at + 32] = bytes(32)
assert image[len(image) - len(site):] == site, "the image does not end with the site"


def said(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True).stdout.strip().split("\n")[0]
    except OSError:
        return "?"


def brotli():
    """The encoder k15's tools/pack.py takes (brotli_encoder there: the same three, in its order)."""
    try:
        import brotli
        return "the Python module " + getattr(brotli, "__version__", "?")
    except ImportError:
        pass
    import ctypes
    import ctypes.util
    lib = ctypes.util.find_library("brotlienc")
    if lib and ctypes.util.find_library("brotlidec"):
        v = ctypes.CDLL(lib).BrotliEncoderVersion()
        return f"libbrotlienc {v >> 24}.{(v >> 12) & 0xFFF}.{v & 0xFFF}"
    if shutil.which("brotli"):
        return "the command, " + (said("brotli", "--version") or "?")
    return "none"


def show(n, v):
    if n == "IP6":
        return str(ipaddress.IPv6Address(v)) if any(v) else "none"
    if n == "OURIP":
        return str(ipaddress.IPv4Address(v.to_bytes(4, "little"))) if v else "none"
    return str(v)


here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
commit = said("git", "-C", here, "rev-parse", "HEAD") or "?"
if said("git", "-C", here, "status", "--porcelain", "--untracked-files=no"):
    commit += " and changes that are not committed"
with open(f"{out}/made", "w") as f:
    f.write(f"""commit: {commit}
assembler: {said(assembler, "--version")}
system: {mkimage.variant(sid["flags"])}, {len(system)} bytes, sha256 {hashlib.sha256(system).hexdigest()}
defines: {defines}
descriptor: {" ".join(f"{n}={show(n, d[n])}" for n in mkimage.NAMES)}
chain: {hashlib.sha256(open(f"{out}/k15/gen.inc", "rb").read()).hexdigest()}
site: NAME={open(f"{out}/name").read().strip()} P80={os.environ.get("P80", "page")} HSTS={os.environ.get("HSTS", "")} CACHE={os.environ.get("CACHE", "600")} COMPRESS={os.environ.get("COMPRESS", "1")} HEADERS={os.environ.get("HEADERS", "")}
packed with: Python {sys.version.split()[0]}, zlib {zlib.ZLIB_RUNTIME_VERSION}, brotli: {brotli()}
key: {"none (an image for comparing: it cannot sign)" if keyless else "its 32 bytes"} at {at}
without its key, sha256 of
  the system ({len(system)} bytes): {hashlib.sha256(system).hexdigest()}
  the site ({len(site)} bytes): {hashlib.sha256(site).hexdigest()}
  the image ({len(image)} bytes): {hashlib.sha256(image).hexdigest()}
""")
