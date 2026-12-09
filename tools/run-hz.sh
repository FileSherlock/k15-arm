#!/bin/sh
# run-hz.sh [QEMU ARGUMENTS]: the PLAT=hz image in QEMU, shaped like the Hetzner server it is
# made for (tools/hz.sh): QEMU's virt machine at EL1 (no EL2), GICv3, a Neoverse-N1, 4 GiB,
# the network card and the random number generator virtio on PCIe (on the root bus: there is
# no firmware to number the buses behind bridges), its serial line on this terminal (DEBUG=1).
# It is built first (make PLAT=hz B=build-hzq: not build-hz, which tools/hz.sh builds for the
# server's address; what the environment has of SITE, NAME, IP, P80..., and DEBUG, is make's
# too, and CRYPTO=0: the image without the AES, PMULL and SHA2 instructions, which PLAT=hz
# uses otherwise). The guest's port 443 is at 127.0.0.1:9443, its port 80 at 127.0.0.1:9080
# (PORT, HPORT: other ports; B: another build directory). Then, from another terminal:
#     B=build-hzq python3 tools/smoke.py 127.0.0.1 9443 9080
# EFI=1: the image is not QEMU's -kernel (the way a kexec enters it) but started by UEFI
# firmware (AAVMF: FW is where its two files are; its variables are a copy in $B, vars.fd,
# which lasts) from the disk that tools/efidisk.py makes of it, $B/disk.img: the way a
# server starts it from its own disk (src/efi.s). The disk is on virtio-scsi and the cards
# are behind PCIe root ports, as the server has them: the firmware numbers the buses, and
# says first what it starts, on the serial line. It takes some ten seconds longer.
cd "$(dirname "$0")/.." || exit 1
B=${B:-build-hzq}
make -s PLAT=hz B="$B" ${DEBUG:+DEBUG=$DEBUG} ${CRYPTO:+CRYPTO=$CRYPTO} || exit 1
G=$(cat "$B/ip")                        # the address the image was built with,
G=${G:-10.0.2.15}                       # or the one QEMU's DHCP server gives its guest
if [ -n "${EFI:-}" ]; then
    FW=${FW:-/usr/share/AAVMF}
    python3 tools/efidisk.py "$B/kernel8.img" "$B/disk.img" >/dev/null || exit 1
    [ -f "$B/vars.fd" ] || cp --sparse=always "$FW/AAVMF_VARS.fd" "$B/vars.fd" || exit 1
    N=p1 R=p2
    set -- -drive "if=pflash,format=raw,readonly=on,file=$FW/AAVMF_CODE.fd" -drive "if=pflash,format=raw,file=$B/vars.fd" \
      -device pcie-root-port,id=p1,chassis=1 -device pcie-root-port,id=p2,chassis=2 -device pcie-root-port,id=p3,chassis=3 \
      -device virtio-scsi-pci,bus=p3 -drive "if=none,id=d0,format=raw,file=$B/disk.img" -device scsi-hd,drive=d0 "$@"
else
    N=pcie.0 R=pcie.0
    set -- -kernel "$B/kernel8.img" "$@"
fi
exec qemu-system-aarch64 -M virt,gic-version=3 -cpu neoverse-n1 -m 4G -display none \
  -serial stdio "$@" \
  -netdev "user,id=n0,net=${G%.*}.0/24,host=${G%.*}.2,hostfwd=tcp:127.0.0.1:${PORT:-9443}-$G:443,hostfwd=tcp:127.0.0.1:${HPORT:-9080}-$G:80" \
  -device virtio-net-pci,disable-legacy=on,bus=$N,netdev=n0 \
  -device virtio-rng-pci,disable-legacy=on,bus=$R
