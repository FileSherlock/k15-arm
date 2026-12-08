#!/bin/sh
# hzload.sh [setup | bench | stress | v6 | handover | all]: the image on its Hetzner server
# (tools/hz.sh put it there), asked from a second server in the same location: what cannot
# be seen from home (a home's line is the limit long before the image is; IPv6, where a
# home has none), and what only real ARM cores show (QEMU on an x86 host orders memory more
# strictly than they do).
#   setup     the load generator gets a compiler, OpenSSL's headers, k15's tools (bench.c,
#             tapc.c, the checks) and what is public of $B: the site, its list, the CA
#   bench     handshakes, requests on kept connections, plain connections a second, and the
#             largest file to 8 clients (k15's bench.c: P processes of W connections each)
#   stress    k15's sitecheck.py, churn.py, abuse.py and 20,000 connections held open, each
#             checking what it gets, while handshakes and requests keep every core busy
#   v6        the page and the largest file over IPv6, byte for byte; port 80; 400 clients;
#             and that no other address of the /64 answers (IP6: the image's)
#   handover  tools/handover.py: slots changing hands between the cores (an image deployed
#             with MAKEARGS='CAP=32 IDLE=1'; seven minutes)
#   all       setup, bench, stress, and v6 if IP6 is said
# Environment: HZ (the image's IPv4 address), LOAD (the load generator's: a Debian server,
# root over ssh with $KEY; x86 with 8 dedicated cores asks more than 4 ARM cores answer, an
# ARM one of 8 does not: its OpenSSL is the slower side), IP6, KEY (~/.ssh/hetzner), B
# (build-hz), P and W (bench: 8 and 64), DUR (stress: seconds of load behind it, 150).
# How many cores are at work the host says: hcloud server metrics --type cpu (100 a core).
cd "$(dirname "$0")/.." || exit 1
case ${1:-all} in setup|bench|stress|v6|handover|all) ;; *) sed -n '2,/^cd /p' "$0" | sed '$d'; exit 1 ;; esac
HZ=${HZ:?the address of the image} LOAD=${LOAD:?the address of the load generator}
KEY=${KEY:-$HOME/.ssh/hetzner}
B=${B:-build-hz}
K15=$(cd "${K15:-../k15}" && pwd) || exit 1
SSH="ssh -i $KEY -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new root@$LOAD"

setup() {
    $SSH 'apt-get update -q >/dev/null 2>&1
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q gcc libc6-dev libssl-dev curl bc python3-cryptography >/dev/null 2>&1
        rm -rf /root/k15load; mkdir -p /root/k15load' || exit 1
    T=$(mktemp -d) && mkdir -p "$T/tools" "$T/b" "$T/build-hz" || exit 1
    for f in tlsclient abuse load hellofuzz sitecheck churn; do cp "$K15/tools/$f.py" "$T/tools/"; done
    cp "$K15/tools/bench.c" "$K15/tools/tapc.c" tools/smoke.py tools/handover.py "$T/tools/"
    sed -i 's/^HOST = "127.0.0.1"$/HOST = os.environ.get("HOST", "127.0.0.1")/' "$T/tools/abuse.py" "$T/tools/load.py"
    sed -i 's/^EXPECT = open(os.path.join(BUILD, /EXPECT = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), /' "$T/tools/abuse.py"
    for f in site.json page80.bin ca.pem name site.conf; do cp "$B/$f" "$T/b/"; done   # (nothing with the key)
    cp -r "$(sed -n 1p "$B/site.conf")" "$T/www"
    ln -s ../www "$T/build-hz/www"                      # (where smoke.py looks for the site)
    tar -C "$T" -cz . | $SSH 'tar -C /root/k15load -xz && cd /root/k15load &&
        gcc -O2 -o bench tools/bench.c -lssl -lcrypto && gcc -O2 -o tapc tools/tapc.c -lssl -lcrypto' || exit 1
    rm -rf "$T"
    echo "set up: $LOAD"
}

# (what runs over there: sh on the load generator, in /root/k15load, HZ = the image's address)
remote() { $SSH "cd /root/k15load && export B=/root/k15load/b HZ=$HZ A='${IP6:-}' P=${P:-8} W=${W:-64} DUR=${DUR:-150} && $1"; }

bench() {
    remote 'one() { printf "%-18s" "$1"; shift; env "$@" ./bench 2>&1 | tail -1 | cut -d: -f3- | cut -c1-140; }
        one handshakes: DST=$HZ:443 P=$P W=$W T=15
        one "kept (100 each):" DST=$HZ:443 P=$P W=$W T=15 KA=100
        one "plain, port 80:" DST=$HZ:80 PLAIN=1 P=$P W=$W T=15
        N=$(cat b/name); s=$(date +%s.%N)
        for i in 1 2 3 4 5 6 7 8; do curl -s --cacert b/ca.pem --connect-to "$N:443:$HZ:443" "https://$N/big.bin" -o /dev/null & done; wait
        echo "the largest file to 8 clients: $(echo "$(date +%s.%N) - $s" | bc) s"'
}

stress() {
    remote 'ulimit -n 100000; SRC=$(hostname -I | cut -d" " -f1); r=0
        run() { n=$1; shift; if "$@" >/tmp/out 2>&1; then echo "ok   $n: $(tail -1 /tmp/out | cut -c1-110)"; else echo "FAIL $n"; tail -4 /tmp/out; r=1; fi; }
        (DST=$HZ:443 P=3 W=48 T=$DUR ./bench 2>&1 | tail -1 | cut -d: -f3- | cut -c1-110 | sed "s/^/behind it, handshakes: /") &
        (DST=$HZ:443 P=2 W=32 KA=50 T=$DUR ./bench 2>&1 | tail -1 | cut -d: -f3- | cut -c1-110 | sed "s/^/behind it, kept: /") &
        sleep 2
        run sitecheck env HOST=$HZ PORT=443 python3 -B tools/sitecheck.py
        run churn env DST=$HZ SRC=$SRC python3 -B tools/churn.py 64 4000
        run abuse env HOST=$HZ PORT=443 HPORT=80 python3 -B tools/abuse.py
        run "20,000 held" env DST=$HZ:443 ./tapc $SRC 2000 20000 www/index.html
        wait; exit $r'
}

v6() {
    [ -n "${IP6:-}" ] || { echo "v6: IP6 is not said"; return 1; }
    remote 'N=$(cat b/name); C="curl -6 -s --cacert b/ca.pem --connect-to $N:443:[$A]:443"; r=0
        $C --max-time 5 "https://$N/" -o /tmp/p && cmp -s /tmp/p www/index.html && echo "ok   the page over IPv6" || { echo "FAIL the page over IPv6"; r=1; }
        $C --max-time 30 "https://$N/big.bin" -o /tmp/big && cmp -s /tmp/big www/big.bin && echo "ok   the largest file over IPv6" || { echo "FAIL the largest file over IPv6"; r=1; }
        [ "$(curl -6 -s --max-time 5 "http://[$A]/" -o /dev/null -w "%{http_code}")" = 200 ] && echo "ok   port 80 over IPv6" || { echo "FAIL port 80 over IPv6"; r=1; }
        n=$(seq 1 400 | xargs -P 32 -I{} $C --max-time 10 "https://$N/" -o /dev/null -w "%{http_code}\n" | grep -c 200)
        [ "$n" = 400 ] && echo "ok   400 clients over IPv6, 32 at a time" || { echo "FAIL $n of 400 clients over IPv6"; r=1; }
        O=$(echo "$A" | sed "s/[0-9a-f]*$/fe/")
        curl -6 -s --max-time 4 --cacert b/ca.pem --connect-to "$N:443:[$O]:443" "https://$N/" -o /dev/null && { echo "FAIL $O answers too"; r=1; } || echo "ok   another address of ours ($O) gets no answer"
        exit $r'
}

handover() { remote 'python3 -B tools/handover.py $HZ 3 32 96'; }

case ${1:-all} in
    setup) setup ;;
    bench) bench ;;
    stress) stress ;;
    v6) v6 ;;
    handover) handover ;;
    all) setup; bench; stress; [ -z "${IP6:-}" ] || v6 ;;
esac
