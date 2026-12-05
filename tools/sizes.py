"""sizes.py NM ELF IMG: the image's size (the site apart), and (with -v) each routine's bytes."""
import subprocess, sys, os
nm, elf, img = sys.argv[1:4]
syms = {}
for l in subprocess.run([nm, "-n", elf], capture_output=True, text=True, check=True).stdout.split("\n"):
    p = l.split()
    if len(p) == 3: syms[p[2]] = (int(p[0], 16), p[1])
code = syms["codend"][0] - syms["_start"][0]
site = syms.get("SITE_LEN", (0,))[0]
print("%s: %d bytes (%d code, %d data, %d site)" % (img, os.path.getsize(img), code, os.path.getsize(img) - code - site, site))
if "-v" in sys.argv:
    t = sorted((a, n) for n, (a, k) in syms.items() if k in "tT" or n == "codend")
    for (a, n), (b, _) in sorted(zip(t, t[1:]), key=lambda x: x[0][0] - x[1][0]):
        print("%6d %s" % (b - a, n))
