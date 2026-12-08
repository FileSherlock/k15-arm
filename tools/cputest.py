#!/usr/bin/env python3
"""cputest.py: which of the machine's processors are at work, by QEMU's word.

Frames go to a power of two of the processors (`drain`), up to four. One that gets none
(the third of three; the fifth and on) must be at rest: halted in `rest` (poll.s), not
going round the polling loop, where its turn at the SYNs of late would be at another
processor's; or never started (`cpus` starts three: PSCI leaves the rest off).

    SMP=3 MON=/tmp/k15mon unshare -Urn tools/tap.sh python3 tools/cputest.py

MON is where tap.sh puts QEMU's monitor; SMP how many processors the machine has.
It also says how many frames each processor that takes any has had from its ring so far
(the ring's count of frames taken out: poll.s); FRAMES=1 in front, after some load from
many clients: and that must be some for each of them.
(k15's tools/cputest.py for this machine: QEMU says of an x86 processor whether it is
halted; of these it says where they are. At rest is one that is at a `wfi`, which only
`rest` has, or just behind it, twice in a row; or one that has never left address 0.)
"""
import os
import re
import socket
import sys
import time

n = int(os.environ.get("SMP", "2"))
s = socket.socket(socket.AF_UNIX)
s.connect(os.environ["MON"])
s.settimeout(5)
WFI = 0xd503207f


def ask(cmd=None):
    if cmd:
        s.sendall(cmd.encode() + b"\n")
    got = b""
    while not got.endswith(b"(qemu) "):
        more = s.recv(65536)
        if not more:
            sys.exit("FAIL: QEMU's monitor is gone (has QEMU ended?)")
        got += more
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", got.decode(errors="replace"))


def where():
    """{processor: its PC}"""
    return {int(c): int(pc, 16) for c, pc in re.findall(r"CPU#(\d+)\r?\n\s*PC=([0-9a-fA-F]+)", ask("info registers -a"))}


def word(at):
    m = re.findall(r":\s*0x([0-9a-fA-F]{8})", ask("xp /1xw 0x%x" % at))
    return int(m[-1], 16) if m else None


def frames(cpus):
    """{processor: frames it has taken out of its ring}, for those of `cpus`."""
    lst = open(os.path.join(os.environ.get("B", "build-virt"), "os.lst"), errors="replace").read()
    myring = int(re.search(r"\*ABS\*:([0-9a-fA-F]+) MYRING\b", lst).group(1), 16)
    out = {}
    for c, x28 in re.findall(r"CPU#(\d+)\r?\n.*?X28=([0-9a-fA-F]+)", ask("info registers -a"), re.S):
        if int(c) in cpus:
            ring = word(int(x28, 16) + myring) | word(int(x28, 16) + myring + 4) << 32
            out[int(c)] = word(ring + 64)
    return out


ask()
first = where()
time.sleep(0.3)
then = where()
halted = sorted(c for c in then if then[c] == first.get(c) and (then[c] == 0 or WFI in (word(then[c]), word(then[c] - 4))))
seen = len(then)
takers = 1
while takers * 2 <= min(n, 4):
    takers *= 2
print("%d processors, %d of them take frames; at rest: %s" % (seen, takers, halted or "none"))
ok = seen == n and len(halted) == n - takers and 0 not in halted    # (which, is a matter of who started first)
took = frames([c for c in then if c not in halted])
print("frames taken from their rings: %s" % took)
if os.environ.get("FRAMES") and not all(took.values()):
    print("FAIL: a processor that takes frames has had none")
    sys.exit(1)
print("ok: the others are at rest, and only they" if ok else "FAIL: %d should be at rest, and not the first" % (n - takers))
sys.exit(0 if ok else 1)
