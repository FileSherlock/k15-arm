#!/usr/bin/env python3
"""graph.py [OUT]: the picture at the top of README.md (docs/pi4.png): k15 next to nginx on
the same Raspberry Pi 4, from the numbers of docs/status.md, which are said here again."""
import sys
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.path import Path
from matplotlib.patches import PathPatch

PANELS = [("New TLS 1.3 connections a second", [("k15", 5700), ("nginx", 1550)]),
          ("Requests a second on kept connections", [("k15", 208900), ("nginx", 44500)])]
TITLE = "k15 next to nginx, on the same Raspberry Pi 4"
SUB = "The same page, certificate and cable; four cores, k15 at 1.5 GHz, Linux at 1.8 GHz; 64 connections at a time. Longer is better."
NOTE = ("k15: a 14 KB image of hand-written AArch64 assembly and the firmware's files, 2 MiB of memory a core.   "
        "nginx 1.26.3 with OpenSSL 3.5.10 on Raspberry Pi OS Lite, 3.9 GB on the card.\n"
        "Measured with bench.c from a PC on the same network, 15 s a row, 2026-12-19.")
INK, INK2, RULE = "#191919", "#666666", "#d9d9d9"
COLOR = {"k15": "#257de0", "nginx": "#f47230"}       # (the entity's, in both panels)

plt.rcParams["font.family"] = ["Noto Sans", "DejaVu Sans"]
fig = plt.figure(figsize=(10, 4.4), dpi=200, facecolor="white")
fig.text(0.05, 0.90, TITLE, fontsize=17, fontweight="bold", color=INK)
fig.text(0.05, 0.825, SUB, fontsize=9.5, color=INK2)
fig.text(0.05, 0.055, NOTE, fontsize=7.5, color=INK2, linespacing=1.6)
bars = []
for i, (head, rows) in enumerate(PANELS):
    ax = fig.add_axes([0.115 + 0.47 * i, 0.26, 0.31, 0.40])
    top = max(v for _, v in rows)
    ax.set_xlim(0, top)
    ax.set_ylim(len(rows) - 0.5, -0.5)
    ax.axis("off")
    ax.text(-0.19, 1.12, head, transform=ax.transAxes, fontsize=11, fontweight="bold", color=INK)
    ax.plot([0, 0], [-0.5, len(rows) - 0.5], color=RULE, lw=1, clip_on=False)
    for y, (name, v) in enumerate(rows):
        ax.text(-0.03, y, name, transform=ax.get_yaxis_transform(), ha="right", va="center", fontsize=11, color=INK)
        ax.annotate(format(v, ","), (v, y), xytext=(6, 0), textcoords="offset points", va="center",
                    fontsize=11, fontweight="bold" if name == "k15" else "normal", color=INK)
        bars.append((ax, y, v, COLOR[name]))
fig.canvas.draw()
for ax, y, v, c in bars:                             # a bar: square at the baseline, round at its end
    (x0, yc), (x1, _) = ax.transData.transform([(0, y), (v, y)])
    h, r = 44, 8                                     # (pixels, at 200 to the inch)
    y0, y1 = yc - h / 2, yc + h / 2
    k = 0.5523 * r
    p = Path([(x0, y0), (x1 - r, y0), (x1 - r + k, y0), (x1, y0 + r - k), (x1, y0 + r), (x1, y1 - r),
              (x1, y1 - r + k), (x1 - r + k, y1), (x1 - r, y1), (x0, y1), (x0, y0)],
             [Path.MOVETO, Path.LINETO, Path.CURVE4, Path.CURVE4, Path.CURVE4, Path.LINETO,
              Path.CURVE4, Path.CURVE4, Path.CURVE4, Path.LINETO, Path.CLOSEPOLY])
    fig.add_artist(PathPatch(p, transform=None, facecolor=c, edgecolor="none"))
fig.savefig(sys.argv[1] if len(sys.argv) > 1 else "docs/pi4.png", facecolor="white")
