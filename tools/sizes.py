"""sizes.py NM ELF IMG: the image's size (the site apart), and (with -v) each routine's bytes.
ELF is the system's (os.elf); the image's own part is found by its descriptor (k15's tools/mkimage.py)."""
import subprocess, sys, os
sys.path.insert(0, os.path.join(os.environ.get("K15", "../k15"), "tools"))
import mkimage
nm, elf, img = sys.argv[1:4]
syms = {}
for l in subprocess.run([nm, "-n", elf], capture_output=True, text=True, check=True).stdout.split("\n"):
    p = l.split()
    if len(p) == 3: syms[p[2]] = (int(p[0], 16), p[1])
code = syms["codend"][0] - syms["_start"][0]
system = syms["DESC"][0] - syms["_start"][0]
site = mkimage.descriptor(open(img, "rb").read(), system)["SITE_LEN"]
print("%s: %d bytes (%d code, %d data, %d site); the system %d of them" % (
    img, os.path.getsize(img), code, os.path.getsize(img) - code - site, site, system))
if "-v" in sys.argv:
    t = sorted((a, n) for n, (a, k) in syms.items() if k in "tT" or n == "codend")
    for (a, n), (b, _) in sorted(zip(t, t[1:]), key=lambda x: x[0][0] - x[1][0]):
        print("%6d %s" % (b - a, n))
