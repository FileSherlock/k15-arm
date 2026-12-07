#!/bin/sh
# run-hz.sh [QEMU ARGUMENTS]: the PLAT=hz image in QEMU, shaped like the Hetzner server it is
# made for (tools/hz.sh): QEMU's virt machine at EL1 (no EL2), GICv3, a Neoverse-N1, 4 GiB,
# the network card and the random number generator virtio on PCIe (on the root bus: there is
# no firmware to number the buses behind bridges), its serial line on this terminal (DEBUG=1).
# It is built first (make PLAT=hz B=build-hzq: not build-hz, which tools/hz.sh builds for the
# server's address; what the environment has of SITE, NAME, IP, P80..., and DEBUG, is make's
# too). The guest's port 443 is at 127.0.0.1:9443, its port 80 at 127.0.0.1:9080 (PORT,
# HPORT: other ports; B: another build directory). Then, from another terminal:
#     B=build-hzq python3 tools/smoke.py 127.0.0.1 9443 9080
cd "$(dirname "$0")/.." || exit 1
B=${B:-build-hzq}
make -s PLAT=hz B="$B" ${DEBUG:+DEBUG=$DEBUG} || exit 1
G=$(cat "$B/ip")                        # the address the image was built with,
G=${G:-10.0.2.15}                       # or the one QEMU's DHCP server gives its guest
exec qemu-system-aarch64 -M virt,gic-version=3 -cpu neoverse-n1 -m 4G -display none \
  -serial stdio -kernel "$B/kernel8.img" \
  -netdev "user,id=n0,net=${G%.*}.0/24,host=${G%.*}.2,hostfwd=tcp:127.0.0.1:${PORT:-9443}-$G:443,hostfwd=tcp:127.0.0.1:${HPORT:-9080}-$G:80" \
  -device virtio-net-pci,disable-legacy=on,bus=pcie.0,netdev=n0 \
  -device virtio-rng-pci,disable-legacy=on,bus=pcie.0 "$@"
