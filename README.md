# k15-arm

[k15](https://github.com/FileSherlock/k15), the 15 KB bare-metal HTTPS operating system,
ported to the Raspberry Pi 4 (BCM2711, Cortex-A72, ARMv8.0-A without crypto extensions).
Hand-written AArch64 assembly: TCP, TLS 1.3 (X25519, ECDSA P-256, AES-128-GCM) and a
static site, in about 12 KB.

Status: serves in QEMU (`-M virt`), and on a Hetzner Cloud ARM64 server (`PLAT=hz`: a
CAX11, which is QEMU's virt under KVM on an Ampere Altra; started by kexec from its Linux).
Not yet run on a real Pi 4. One core, a fixed IPv4 address, no DHCP or IPv6.

## Build

Needs `aarch64-linux-gnu-` binutils, Python 3 with `cryptography`, and a checkout of
[k15](https://github.com/FileSherlock/k15) next to this one (`../k15`, or `K15=`).

```bash
make IP=192.168.1.50 NAME=example.org SITE=www   # -> build/kernel8.img for the Pi 4
make PLAT=virt B=build-virt                      # the QEMU image
make PLAT=hz IP=203.0.113.7 NAME=203.0.113.7 CERT=cert-hz   # -> build-hz/, for the server
```

## Run

```bash
tools/run.sh             # QEMU: https://127.0.0.1:8443/, http://127.0.0.1:8080/
python3 tools/smoke.py   # end-to-end check, from another terminal
make test                # unit tests in QEMU
tools/run-hz.sh          # the hz image in QEMU as the server has it: 127.0.0.1:9443, :9080
HZ=203.0.113.7 tools/hz.sh   # the hz image on that server (kexec, as root over ssh), then checks
```

On a Pi 4: copy `start4.elf`, `fixup4.dat` and `bcm2711-rpi-4-b.dtb` from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) `boot/` and
`build/kernel8.img` to a FAT32 SD card, with a `config.txt` of:

```
arm_64bit=1
kernel=kernel8.img
enable_uart=1
```

On Hetzner Cloud: a CAX server (ARM64) with Debian and your SSH key for root.
`HZ=<its IPv4> tools/hz.sh` builds the image for that address, starts it from Debian by
kexec and checks it; `hcloud server reset <name>` brings Debian back. Measured on a CAX11
(2026-12-07, from a CAX21 in the same location): about 3,800 TLS handshakes a second (with
the client's four cores nearly busy), 34,000 plain HTTP connections a second, 91,000
requests a second on kept-alive connections, 20,000 connections open at once.
