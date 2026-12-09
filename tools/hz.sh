#!/bin/sh
# hz.sh [deploy | wait | check | all | disk]: the PLAT=hz image on the Hetzner Cloud ARM64 server
# it is made for (a CAX11: QEMU's virt machine under KVM, entered at EL1, its cards virtio on
# PCIe). The server runs Debian, which the image replaces by kexec; a reset (PSCI's
# SYSTEM_RESET, which is what a fault ends in, or `hcloud server reset <name>`) brings
# Debian back.
#   deploy  builds `make PLAT=hz B=build-hz IP=$IP IP6=$IP6 NAME=$HZ CERT=cert-hz` (a private CA and
#           a leaf for that address, made in cert-hz/ the first time), copies the image to
#           root@$HZ (ssh with $KEY), installs kexec-tools there if it is not, loads the
#           image (-i: purgatory would hash all RAMSZ of it with the caches off) and
#           executes it, behind ssh's back
#   wait    until port 443 answers (90 s at most)
#   check   tools/smoke.py, and from k15 (K15, default ../k15: copies of its tools, told
#           where the server is and what its page is) abuse.py, hellofuzz.py (2000), load.py
#           seq 100 and burst 32,64, and sitecheck.py quick if the site is k15's test site
#   all     (the default) all three
#   disk    no Debian and no kexec: builds the same image, makes of it the disk that the
#           server's firmware starts it from (tools/efidisk.py: $B/disk.img; src/efi.s), and
#           writes that over the server's own disk (dd to /dev/sda: what is on it is gone),
#           by way of Hetzner's rescue system. Before: `hcloud server enable-rescue --ssh-key
#           <key> <name>` and `hcloud server reset <name>` (the rescue system has a host key
#           of its own: `ssh-keygen -R $HZ` before, and again after). After: `hcloud server
#           reset <name>`, then `wait` and `check`. From then on a reset starts the image
#           anew, and a snapshot of the server (`hcloud server create-image --type snapshot
#           <name>`) is the image as an appliance: built with IP=, a server made of it asks
#           for its own address (MAKEARGS='NAME=...': the name in its certificate, which is
#           $HZ otherwise). NOT TRIED on a server yet (there was none); the same disk starts
#           under the same kind of firmware in QEMU (EFI=1 tools/run-hz.sh).
# Environment: HZ (the server's IPv4 address: there is no default), IP (the address built
# into the image: $HZ; IP= for none: it asks the host's DHCP server, which gives it $HZ),
# IP6 (an IPv6 address as well: one of the server's /64, which the host routes to it as
# soon as a neighbour answers for it), MAKEARGS (more for make: CAP=32 IDLE=1), KEY (~/.ssh/hetzner),
# B (build-hz), CERT (cert-hz), SITE (www; k15's test site: python3 -B ../k15/tools/mksite.py
# build-hz/www 1, SITE=build-hz/www).
# `check` takes PORT and HPORT too (443, 80): HZ=127.0.0.1 PORT=9443 HPORT=9080 B=build-hzq
# checks the image of tools/run-hz.sh.
cd "$(dirname "$0")/.." || exit 1
case ${1:-all} in deploy|wait|check|all|disk) ;; *) sed -n '2,/^cd /p' "$0" | sed '$d'; exit 1 ;; esac
HZ=${HZ:?the address of the server}
KEY=${KEY:-$HOME/.ssh/hetzner}
export B=${B:-build-hz}
K15=$(cd "${K15:-../k15}" && pwd) || exit 1
SSH="ssh -i $KEY -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new"

build() {
    # shellcheck disable=SC2086
    make -s PLAT=hz B="$B" IP="${IP-$HZ}" IP6="${IP6:-}" NAME="$HZ" CERT="${CERT:-cert-hz}" ${MAKEARGS:-} || exit 1
}

deploy() {
    build
    scp -q -i "$KEY" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$B/kernel8.img" "root@$HZ:/root/k15.img" || exit 1
    $SSH "root@$HZ" 'command -v kexec >/dev/null || { apt-get update -q >/dev/null; DEBIAN_FRONTEND=noninteractive apt-get install -y -q kexec-tools >/dev/null; }
        kexec -i -l /root/k15.img || exit 1
        nohup sh -c "sleep 1; kexec -e" </dev/null >/dev/null 2>&1 &' || exit 1
    echo "deployed: $B/kernel8.img to $HZ"
}

disk() {
    build
    python3 tools/efidisk.py "$B/kernel8.img" "$B/disk.img" || exit 1
    # (not under a system that runs from that disk: it would write its own blocks over ours afterwards)
    $SSH "root@$HZ" 'if grep -q "^/dev/sda" /proc/mounts /proc/swaps; then
            echo "/dev/sda is in use on this server: not the rescue system (see tools/hz.sh)" >&2; exit 1; fi
        dd of=/dev/sda bs=1M conv=fsync status=none' < "$B/disk.img" || exit 1
    echo "written: $B/disk.img to the disk of $HZ (hcloud server reset <name>)"
}

wait443() {
    n=0
    until python3 -c "import socket,sys; socket.create_connection(('$HZ', 443), 2).close()" 2>/dev/null; do
        n=$((n + 2)); [ $n -ge 90 ] && { echo "$HZ:443 does not answer (hcloud server reset, and deploy again)"; exit 1; }
        sleep 2
    done
    echo "$HZ:443 answers"
}

check() {
    T=$(mktemp -d) && mkdir -p "$T/tools" "$T/www" || exit 1
    trap 'rm -rf "$T"' EXIT
    for f in tlsclient abuse load hellofuzz sitecheck; do cp "$K15/tools/$f.py" "$T/tools/"; done
    sed -i 's/^HOST = "127.0.0.1"$/HOST = os.environ.get("HOST", "127.0.0.1")/' "$T/tools/abuse.py" "$T/tools/load.py"
    sed -i 's/^EXPECT = open(os.path.join(BUILD, /EXPECT = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), /' "$T/tools/abuse.py"
    S=$(sed -n 1p "$B/site.conf")                       # the site: its index.html is what
    cp "$S/index.html" "$T/www/"                        # abuse.py and load.py expect at /
    AB=$(cd "$B" && pwd) P=${PORT:-443} H=${HPORT:-80}
    r=0
    python3 -B tools/smoke.py "$HZ" $P $H || r=1
    (cd "$T" && B=$AB HOST=$HZ PORT=$P HPORT=$H python3 -B tools/abuse.py) || r=1
    (cd "$T" && B=$AB HOST=$HZ PORT=$P SRC=0.0.0.0 python3 -B tools/hellofuzz.py 2000) || r=1
    (cd "$T" && B=$AB HOST=$HZ PORT=$P python3 -B tools/load.py seq 100) || r=1
    (cd "$T" && B=$AB HOST=$HZ PORT=$P python3 -B tools/load.py burst 32,64) || r=1
    if [ -f "$S/big.bin" ]; then
        (cd "$T" && B=$AB HOST=$HZ PORT=$P python3 -B tools/sitecheck.py quick) || r=1
    fi
    [ $r = 0 ] && echo "all checks passed on $HZ" || echo "some checks FAILED on $HZ"
    return $r
}

case ${1:-all} in
    deploy) deploy ;;
    wait) wait443 ;;
    check) check ;;
    all) deploy; wait443; check ;;
    disk) disk ;;
esac
