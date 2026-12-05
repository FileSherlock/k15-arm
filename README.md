# k15-arm

[k15](https://github.com/FileSherlock/k15), the 15 KB bare-metal HTTPS operating system,
ported to the Raspberry Pi 4 (BCM2711, Cortex-A72, ARMv8.0-A without crypto extensions).
Hand-written AArch64 assembly: TCP, TLS 1.3 (X25519, ECDSA P-256, AES-128-GCM) and a
static site, in about 12 KB.

Status: serves in QEMU (`-M virt`). Not yet run on a real Pi 4. One core, a fixed IPv4
address, no DHCP or IPv6.

## Build

Needs `aarch64-linux-gnu-` binutils, Python 3 with `cryptography`, and a checkout of
[k15](https://github.com/FileSherlock/k15) next to this one (`../k15`, or `K15=`).

```bash
make IP=192.168.1.50 NAME=example.org SITE=www   # -> build/kernel8.img for the Pi 4
make PLAT=virt B=build-virt                      # the QEMU image
```

## Run

```bash
tools/run.sh             # QEMU: https://127.0.0.1:8443/, http://127.0.0.1:8080/
python3 tools/smoke.py   # end-to-end check, from another terminal
make test                # unit tests in QEMU
```

On a Pi 4: copy `start4.elf`, `fixup4.dat` and `bcm2711-rpi-4-b.dtb` from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) `boot/` and
`build/kernel8.img` to a FAT32 SD card, with a `config.txt` of:

```
arm_64bit=1
kernel=kernel8.img
enable_uart=1
```
