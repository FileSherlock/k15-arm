#!/bin/sh
# run.sh [QEMU ARGUMENTS]: the PLAT=virt image in QEMU, its serial line on this terminal.
# It is built first (make PLAT=virt B=build-virt; what the environment has of SITE, NAME,
# IP, P80... is make's too, and CRYPTO=1: the image that uses the AES, PMULL and SHA2
# instructions, which the processor QEMU plays here has). The guest's port 443 is at
# 127.0.0.1:8443, its port 80 at 127.0.0.1:8080 (PORT, HPORT: other ports; B: another build
# directory). Then, from another terminal: python3 tools/smoke.py
#
# On a Raspberry Pi 4: `make PLAT=rpi4 IP=<its address> NAME=<the name or address clients ask for>`
# makes build/kernel8.img (the image answers on the address it is built with, IP; without
# one, on the address a DHCP server gives it). An SD card with a FAT32 partition takes
# the firmware's files (start4.elf, fixup4.dat and bcm2711-rpi-4-b.dtb, from boot/ of
# github.com/raspberrypi/firmware), build/kernel8.img next to them, and a config.txt that
# says:
#     arm_64bit=1
#     kernel=kernel8.img
#     enable_uart=1
# (the firmware loads the image at 0x80000 and enters it in EL2, as link.ld and start.s
# expect).
cd "$(dirname "$0")/.." || exit 1
B=${B:-build-virt}
make -s PLAT=virt B="$B" ${CRYPTO:+CRYPTO=$CRYPTO} || exit 1
G=$(cat "$B/ip")                        # the address the image was built with,
G=${G:-10.0.2.15}                       # or the one QEMU's DHCP server gives its guest
exec qemu-system-aarch64 -M virt,virtualization=on -cpu max -m 1024 -display none -serial stdio \
  -kernel "$B/kernel8.img" -global virtio-mmio.force-legacy=false \
  -netdev "user,id=n0,net=${G%.*}.0/24,host=${G%.*}.2,hostfwd=tcp:127.0.0.1:${PORT:-8443}-$G:443,hostfwd=tcp:127.0.0.1:${HPORT:-8080}-$G:80" \
  -device virtio-net-device,netdev=n0 "$@"
