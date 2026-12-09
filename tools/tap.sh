#!/usr/bin/env bash
# tap.sh COMMAND [ARGS...]: the image on a tap interface instead of QEMU's user network, and
# a command run against it: a real Ethernet segment (ARP, neighbour discovery, the host's
# own TCP, DHCP from a server that is ours to choose). k15's tap.sh for this image: its
# tools run here as they are, from this directory (they find the image's files in $B):
#     make                                              (build-virt; this script builds none)
#     unshare -Urn tools/tap.sh python3 ../k15/tools/acktest.py
# No root needed inside a throwaway namespace (unshare -Urn). Environment:
#   B=build-virt   the image's build directory      PLAT=virt|hz   the machine (tools/run.sh,
#   SMP=n          processors (default 1)                          tools/run-hz.sh)
#   MEM=n          MiB (default 1024: RAMSZ; hz: 4096)
#   LOSS=n         n% of the packets lost each way  REORDER=n   n% overtake the others
#   DELAY=n        ms to the guest                  MTU=n       the tap's, once the guest answers
#                  (LOSS, REORDER and DELAY go together)
#   MON=path       QEMU's monitor on that socket    QEMU='...'  more arguments for QEMU
#   DHCPD='CMD'    another DHCP server than k15's tools/dhcpd.py; DHCPD=none: none, and then
#                  COMMAND is not kept waiting for the guest (it is the server), unless
#                  STATIC=1 says that the image has its address
# The host is 10.0.2.2 and 10.0.2.32-63; the guest is 10.0.2.15: the address its image was
# built with, or the one it is given here. An image with an IPv6 address ($B/ip6: make
# IP6=fd00:15::15) has the host at fd00:15::2 and fd00:15::32 to ::63 as well.
set -euo pipefail
cd "$(dirname "$0")/.."
B=$(realpath "${B:-build-virt}")           # (absolute: k15's tools look from their own place)
export B
K15=${K15:-../k15}
NAME=$(cat "$B/name")
TAP=k2t

QEMU_PID= DPID= LOG=
trap 'kill $QEMU_PID $DPID 2>/dev/null || true; [[ -z $QEMU_PID ]] || wait $QEMU_PID 2>/dev/null || true
      ip link del "$TAP" 2>/dev/null || true; [[ -z $LOG ]] || rm -f "$LOG"' EXIT
LOSS=${LOSS:-0}
[[ $LOSS =~ ^[0-9]+$ ]] && LOSS=$((10#$LOSS)) && ((LOSS <= 100)) || { echo "LOSS: a whole number of percent, 0 to 100"; exit 1; }
ip link del "$TAP" 2>/dev/null || true
ip tuntap add dev "$TAP" mode tap
if [[ -s $B/ip6 ]]; then
  sysctl -q "net.ipv6.conf.$TAP.accept_ra=0" 2>/dev/null || true
  ip -6 addr add fd00:15::2/64 dev "$TAP" nodad
  for i in $(seq 32 63); do ip -6 addr add "fd00:15::$i/64" dev "$TAP" nodad; done
else
  sysctl -q "net.ipv6.conf.$TAP.disable_ipv6=1" 2>/dev/null || true
  ip link set "$TAP" multicast off
fi
ip addr add 10.0.2.2/24 dev "$TAP"
for i in $(seq 32 63); do ip addr add "10.0.2.$i/24" dev "$TAP"; done
ip link set "$TAP" up
NETEM=()                                   # (one qdisc for all that is asked of the way to the guest)
((LOSS)) && NETEM+=(loss "$LOSS%")
[[ -n ${REORDER:-} || -n ${DELAY:-} ]] && NETEM+=(delay "${DELAY:-5}ms")
[[ -n ${REORDER:-} ]] && NETEM+=(reorder "$REORDER%")
[[ -n ${DELAY:-} ]] && NETEM+=(limit 100000)
((${#NETEM[@]})) && tc qdisc add dev "$TAP" root netem "${NETEM[@]}"
if ((LOSS)); then                          # (and from the guest: one in 100 / LOSS)
  tc qdisc add dev "$TAP" handle ffff: ingress
  tc filter add dev "$TAP" parent ffff: protocol ip u32 match u32 0 0 action gact pass random netrand drop $((100 / LOSS))
  tc filter add dev "$TAP" parent ffff: protocol ipv6 u32 match u32 0 0 action gact pass random netrand drop $((100 / LOSS))
fi
case ${DHCPD-} in
  none) ;;
  "") python3 "$K15/tools/dhcpd.py" "$TAP" >/dev/null 2>&1 & DPID=$!;;
  *) bash -c "$DHCPD" >/dev/null 2>&1 & DPID=$!;;
esac
LOG=$(mktemp)
NET="tap,id=n0,ifname=$TAP,script=no,downscript=no"
if [[ ${PLAT:-virt} == hz ]]; then
  M=(-M virt,gic-version=3 -cpu neoverse-n1 -m "${MEM:-4096}" -netdev "$NET"
     -device virtio-net-pci,disable-legacy=on,bus=pcie.0,netdev=n0
     -device virtio-rng-pci,disable-legacy=on,bus=pcie.0)
else
  M=(-M virt,virtualization=on -cpu max -m "${MEM:-1024}" -global virtio-mmio.force-legacy=false
     -netdev "$NET" -device virtio-net-device,netdev=n0)
fi
# shellcheck disable=SC2086
qemu-system-aarch64 "${M[@]}" -smp "${SMP:-1}" -display none -no-reboot -serial stdio \
  -kernel "$B/kernel8.img" ${MON:+-monitor unix:$MON,server,nowait} ${QEMU:-} >"$LOG" 2>&1 </dev/null &
export QEMU_PID=$!
[[ ${DHCPD-} == none && -z ${STATIC:-} ]] && { "$@"; exit; }

CURL=(curl -s --max-time 3 -o /dev/null --interface 10.0.2.32 --connect-to "$NAME:443:10.0.2.15:443")
[[ -s $B/ca.pem ]] && CURL+=(--cacert "$B/ca.pem")
up=
for _ in $(seq 1 40); do
  if "${CURL[@]}" "https://$NAME/"; then up=1; break; fi
  sleep 0.25
done
[[ -n "$up" ]] || { echo "FAIL: guest not answering over tap (verified fetch)"; cat "$LOG"; exit 1; }
[[ -n ${MTU:-} ]] && ip link set "$TAP" mtu "$MTU"
"$@"
