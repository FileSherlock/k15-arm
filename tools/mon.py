#!/usr/bin/env python3
"""mon.py HOST[:PORT] [SECONDS]: what a machine made with MON=1 says it is doing.

Such a system (src/mon.s) writes its numbers over the end of what port 80 says to everyone:
the line `k15 ` and 128 hex digits, of which the last 88 are eleven numbers of 32 bits
(src/os.s, MONV): processors that take frames, seconds since the last reset, a Pi's
temperature in 1/1000 degrees and what its firmware says of throttling, each of up to four
processors' naps, TLS handshakes, requests answered, frames lost to a full ring. The machine
makes them anew once a second.

This asks port 80 every SECONDS (default 2; 0: once, and the numbers as they are) and
prints a line each time: how long it has been up, the temperature, what the firmware
complains of, how busy each processor was since the line before (an idle one naps every
38 us, 26,367 times a second on a Pi: what is missing of that it was at work; QEMU's naps
take longer, so there an idle processor looks a third busy), handshakes and requests a
second, frames lost. PORT: 80 (tools/run.sh has it at 127.0.0.1:8080).
"""
import http.client
import re
import sys
import time

NAPS = 54_000_000 / 2048        # a second, on a processor with nothing to do (start.s: the event stream's bit 10)
FIELDS = ("cpus", "up", "temp", "thr", "nap0", "nap1", "nap2", "nap3", "handshakes", "requests", "lost")
THR = ((0, "too little voltage"), (1, "the clock capped"), (2, "throttled"), (3, "at the soft temperature limit"))


def numbers(body):
    """The eleven numbers of what port 80 said, or None if it has no such line."""
    m = re.search(rb"k15 ([0-9a-f]{128})\n\Z", body)
    if not m:
        return None
    d = m.group(1)[-8 * len(FIELDS):]
    return dict(zip(FIELDS, (int(d[i:i + 8], 16) for i in range(0, len(d), 8))))


def ask(host, port):
    c = http.client.HTTPConnection(host, port, timeout=5)
    try:
        c.request("GET", "/")
        return numbers(c.getresponse().read())
    finally:
        c.close()


def firmware(thr):
    now = [n for b, n in THR if thr >> b & 1]
    was = [n for b, n in THR if thr >> (16 + b) & 1 and not thr >> b & 1]
    return ", ".join(now + ["%s (earlier)" % n for n in was]) or "ok"


def line(n, before, dt):
    up = n["up"]
    out = ["up %d d %02d:%02d:%02d" % (up // 86400, up // 3600 % 24, up // 60 % 60, up % 60)]
    if n["temp"]:
        out += ["%.1f C" % (n["temp"] / 1000), firmware(n["thr"])]
    if before:
        d = lambda k: (n[k] - before[k]) % (1 << 32)
        busy = [min(100, max(0, round(100 * (1 - d("nap%d" % i) / (NAPS * dt))))) for i in range(n["cpus"])]
        out += ["busy " + " ".join("%d%%" % b for b in busy),
                "%.0f handshakes/s" % (d("handshakes") / dt), "%.0f requests/s" % (d("requests") / dt)]
    else:
        out += ["%d processors" % n["cpus"], "%d handshakes" % n["handshakes"], "%d requests" % n["requests"]]
    return "  ".join(out + ["%d frames lost" % n["lost"]])


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    host, _, port = sys.argv[1].partition(":")
    every = float(sys.argv[2]) if len(sys.argv) > 2 else 2
    before = t0 = None
    while True:
        try:
            n, t = ask(host, int(port or 80)), time.monotonic()
        except OSError as e:
            sys.exit("mon.py: %s does not answer on port %s: %s" % (host, port or 80, e))
        if n is None:
            sys.exit("mon.py: what port 80 says there has no numbers: not an image made with MON=1")
        print(line(n, before, t - t0 if before else 0), flush=True)
        if not every:
            return
        before, t0 = n, t
        time.sleep(every)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
