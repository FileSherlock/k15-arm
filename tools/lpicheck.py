#!/usr/bin/env python3
"""lpicheck.py [IMAGE]: the PLAT=hz image takes the interrupt controller's tables out of its RAM.

A Linux that starts the image by kexec leaves the GIC's ITS and LPIs on, with their tables
in RAM that is the image's afterwards, and the host writes into them when it stops the
machine (hzstart.s has the story). Here QEMU stands for that host (its TCG has an ITS:
-M virt,gic-version=3), and test/lpion.s for that Linux:
  - lpion.s alone: the ITS is on, its two tables are valid, every redistributor's LPIs are
    on (what the check is made of);
  - lpion.s, then the image: all of that is off, and the server answers (tools/smoke.py);
  - the image by -kernel on a machine without an ITS (its=off), and on one with a GIC of
    version 2: it answers there too (a fault would be the machine's reset: -no-reboot ends
    QEMU then).
IMAGE: another image than $B/kernel8.img, for which $B's files hold (one from before
hzstart.s did this fails the second check). Environment: B (build-hzq: built first by
`make PLAT=hz B=build-hzq`, as tools/run-hz.sh does, with what the environment has of
CRYPTO; not when an IMAGE is given), SMP (processors, 2), PORT, HPORT (9443, 9080: where
the guest's ports 443 and 80 are meanwhile).
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
os.chdir(ROOT)
B = os.environ.get("B", "build-hzq")
IMAGE = sys.argv[1] if len(sys.argv) > 1 else os.path.join(B, "kernel8.img")
SMP = int(os.environ.get("SMP", "2"))
PORT, HPORT = os.environ.get("PORT", "9443"), os.environ.get("HPORT", "9080")
ITS, GICR = 0x08080000, 0x080a0000          # (QEMU's virt; a redistributor is 0x20000)
LPION, AT = 0x80000000, 0x42080000          # (test/lpion.s: itself, and the image)
T = "toolchain/usr"
X = (T + "/bin/" if os.path.isdir(T + "/bin") else "") + "aarch64-linux-gnu-"
ENV = dict(os.environ, LD_LIBRARY_PATH=os.path.join(ROOT, T, "lib/x86_64-linux-gnu"), B=B)
if len(sys.argv) < 2:
    subprocess.run(["make", "-s", "PLAT=hz", "B=" + B] + ["CRYPTO=" + c for c in [os.environ.get("CRYPTO")] if c], check=True)
G = open(os.path.join(B, "ip")).read() or "10.0.2.15"
NET = ["-netdev", "user,id=n0,net=%s.0/24,host=%s.2,hostfwd=tcp:127.0.0.1:%s-%s:443,hostfwd=tcp:127.0.0.1:%s-%s:80"
       % (G.rsplit(".", 1)[0], G.rsplit(".", 1)[0], PORT, G, HPORT, G),
       "-device", "virtio-net-pci,disable-legacy=on,bus=pcie.0,netdev=n0",
       "-device", "virtio-rng-pci,disable-legacy=on,bus=pcie.0"]


class Qemu:
    """The machine, with QEMU's own word on it (QMP on its standard input and output)."""

    def __init__(self, machine, *args):
        self.p = subprocess.Popen(["qemu-system-aarch64", "-M", "virt," + machine, "-cpu", "neoverse-n1", "-m", "4G",
                                   "-smp", str(SMP), "-display", "none", "-no-reboot", "-qmp", "stdio", *args],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        self.p.stdout.readline()
        self.ask("qmp_capabilities")

    def ask(self, command, **arguments):
        self.p.stdin.write(json.dumps({"execute": command, "arguments": arguments}) + "\n")
        self.p.stdin.flush()
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise AssertionError("QEMU has ended: the machine was reset (a fault)")
            if "return" in json.loads(line):
                return json.loads(line)["return"]

    def reg(self, at, size="w"):
        return int(self.ask("human-monitor-command", **{"command-line": "xp /1%sx 0x%x" % (size, at)}).split(":")[1], 16)

    def lpis(self):
        """What is on: the ITS, its device table, its collection table, each redistributor's LPIs."""
        on = [self.reg(ITS) & 1, self.reg(ITS + 0x100, "g") >> 63, self.reg(ITS + 0x108, "g") >> 63]
        return on + [self.reg(GICR + 0x20000 * i) & 1 for i in range(SMP)]

    def end(self):
        self.p.kill()
        self.p.wait()


def load(file, at, *more):
    return ["-device", "loader,file=%s,addr=0x%x,force-raw=on%s" % (file, at, "".join("," + m for m in more))]


def answers(q):
    time.sleep(4)
    r = subprocess.run([sys.executable, "-B", "tools/smoke.py", "127.0.0.1", PORT, HPORT], env=ENV, capture_output=True, text=True)
    q.ask("query-status")
    assert r.returncode == 0, "tools/smoke.py:\n" + r.stdout
    return "and it answers"


def linux():
    """lpion.s alone: the ITS, its tables and every redistributor's LPIs are on"""
    q = Qemu("gic-version=3", *load(STUB, LPION, "cpu-num=0"))
    try:
        time.sleep(1)
        on = q.lpis()
        assert all(on), "on: %s" % on
    finally:
        q.end()


def taken():
    """lpion.s, then the image: all of them are off"""
    q = Qemu("gic-version=3", *load(STUB, LPION, "cpu-num=0"), *load(IMAGE, AT), *NET)
    try:
        note = answers(q)
        on = q.lpis()
        assert not any(on), "still on (ITS, device table, collection table, redistributors): %s" % on
        return note
    finally:
        q.end()


def alone(machine):
    q = Qemu(machine, "-kernel", IMAGE, *NET)
    try:
        return answers(q)
    finally:
        q.end()


def no_its():
    """the image on a machine without an ITS"""
    return alone("gic-version=3,its=off")


def gic2():
    """the image on a machine with a GIC of version 2"""
    return alone("gic-version=2")


if __name__ == "__main__":
    STUB = os.path.join(B, "lpion.bin")
    subprocess.run([X + "as", "-march=armv8-a", "--fatal-warnings", "-o", STUB + ".o", "test/lpion.s"], check=True, env=ENV)
    subprocess.run([X + "objcopy", "-O", "binary", STUB + ".o", STUB], check=True, env=ENV)
    failed = 0
    for check in (linux, taken, no_its, gic2):
        try:
            mark, note = "ok  ", check()
        except Exception as e:
            mark, note, failed = "FAIL", "%s: %s" % (type(e).__name__, e), failed + 1
        print("%s %s%s" % (mark, check.__doc__, " (%s)" % note if note else ""))
    sys.exit(1 if failed else 0)
