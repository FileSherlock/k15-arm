#!/usr/bin/env python3
"""armfree.py [-w SECONDS] [TYPE ...]: is there an ARM64 server to be had, to run the hz
image on (tools/hz.sh)? It asks, and creates nothing.

  Hetzner Cloud (hcloud, context $HCLOUD_CONTEXT, default k15-dev): for each TYPE (default
    cax11 cax21 cax31 cax41) the locations whose `available` the API says is true.
  Oracle Cloud (oci, ~/.oci/config: only if both are there): a capacity report for
    VM.Standard.A1.Flex (Ampere A1: $OCPUS cores, default 4, 6 GiB each) in every
    availability domain of the configured region.

Exit status 0 if anything is free, 1 if nothing is. With -w it asks again every SECONDS
(60 at least) until something is, says so (a line, the terminal's bell, a desktop
notification where there is notify-send), and ends: `tools/armfree.py -w 300 && ...`.
In between it prints a line only when the answer changes.

What the hosts say is their word, not a promise: a create can still be refused
(resource_unavailable), and one has been seen to work minutes before every location said
no. So a server that runs is worth keeping until its tests are done.
"""
import json
import os
import shutil
import subprocess
import sys
import time

ARGS = sys.argv[1:]
WAIT = 0
if ARGS[:1] == ["-w"]:
    WAIT, ARGS = max(60, int(ARGS[1])), ARGS[2:]
if any(a.startswith("-") for a in ARGS):
    sys.exit(__doc__)
TYPES = ARGS or ["cax11", "cax21", "cax31", "cax41"]
OCPUS = int(os.environ.get("OCPUS", "4"))
ENV = dict(os.environ, HCLOUD_CONTEXT=os.environ.get("HCLOUD_CONTEXT", "k15-dev"))


def run(*cmd):
    """The command's JSON, or a string that says why there is none."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=90, env=ENV)
    except (OSError, subprocess.TimeoutExpired) as x:
        return "%s: %s" % (cmd[0], x)
    if p.returncode:
        return (p.stderr or p.stdout).strip().splitlines()[-1][:120] if (p.stderr or p.stdout).strip() else "failed"
    try:
        return json.loads(p.stdout)
    except ValueError:
        return "no JSON from %s" % cmd[0]


def hetzner():
    """{type: [locations where it is free]}, {type: why unknown}."""
    free, err = {}, {}
    if not shutil.which("hcloud"):
        return free, {"hetzner": "no hcloud"}
    for t in TYPES:
        d = run("hcloud", "server-type", "describe", t, "-o", "json")
        if isinstance(d, str):
            err[t] = d
        elif "locations" not in d:
            err[t] = "this hcloud does not say where a type is available"
        else:
            free[t] = [l["name"] for l in d["locations"] if l.get("available")]
    return free, err


def oracle():
    """{availability domain: status}, or {} without oci; and why not, if it failed."""
    cfg = os.path.expanduser(os.environ.get("OCI_CLI_CONFIG_FILE", "~/.oci/config"))
    if not shutil.which("oci") or not os.path.exists(cfg):
        return {}, None
    tenancy = next((l.split("=", 1)[1].strip() for l in open(cfg) if l.replace(" ", "").startswith("tenancy=")), None)
    ads = run("oci", "iam", "availability-domain", "list")
    if isinstance(ads, str) or not tenancy:
        return {}, ads if isinstance(ads, str) else "no tenancy in %s" % cfg
    out = {}
    shape = json.dumps([{"instanceShape": "VM.Standard.A1.Flex",
                         "instanceShapeConfig": {"ocpus": OCPUS, "memoryInGbs": 6 * OCPUS}}])
    for ad in (a["name"] for a in ads["data"]):
        d = run("oci", "compute", "compute-capacity-report", "create", "--availability-domain", ad,
                "--compartment-id", tenancy, "--shape-availabilities", shape)
        out[ad] = d if isinstance(d, str) else d["data"]["shape-availabilities"][0]["availability-status"]
    return out, None


def look():
    """(lines that say what was found, what is free)."""
    lines, found = [], []
    free, err = hetzner()
    for t in TYPES:
        if t in err:
            lines.append("hetzner %-6s ?  (%s)" % (t, err[t]))
        elif free[t]:
            lines.append("hetzner %-6s FREE in %s" % (t, ", ".join(free[t])))
            found.append("hcloud server create --type %s --location %s --image debian-12 --ssh-key k15-dev --name k15-arm-test"
                         % (t, free[t][0]))
        else:
            lines.append("hetzner %-6s none" % t)
    if "hetzner" in err:
        lines.append("hetzner        ?  (%s)" % err["hetzner"])
    ads, why = oracle()
    if why:
        lines.append("oracle  A1.Flex ?  (%s)" % why)
    for ad, st in ads.items():
        if st == "AVAILABLE":
            lines.append("oracle  A1.Flex x %d FREE in %s" % (OCPUS, ad))
            found.append("oci compute instance launch --shape VM.Standard.A1.Flex --availability-domain %s ..." % ad)
        else:
            lines.append("oracle  A1.Flex x %d %s in %s" % (OCPUS, "none" if st == "OUT_OF_HOST_CAPACITY" else st, ad))
    return lines, found


last = None
while True:
    lines, found = look()
    if lines != last:
        print(time.strftime("%Y-%m-%d %H:%M:%S"))
        for l in lines:
            print("  " + l)
        sys.stdout.flush()
        last = lines
    if found:
        print("to have it:")
        for f in found:
            print("  " + f)
        if WAIT:
            sys.stdout.write("\a")
            if shutil.which("notify-send"):
                subprocess.run(["notify-send", "ARM server free", lines[0] if len(lines) == 1 else "; ".join(
                    l.strip() for l in lines if "FREE" in l)], check=False)
        sys.exit(0)
    if not WAIT:
        sys.exit(1)
    time.sleep(WAIT)
