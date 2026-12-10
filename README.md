# k15-arm

[k15](https://github.com/FileSherlock/k15), the 15 KB bare-metal HTTPS operating system,
ported to AArch64: hand-written assembly for TCP, TLS 1.3 (X25519, ECDSA P-256,
AES-128-GCM) and a static site, in about 12 KB.

Targets AArch64 virtual machines (`PLAT=virt`, the default: QEMU `-M virt` with virtio-net)
and ARM64 cloud servers (`PLAT=hz`: Hetzner Cloud CAX, QEMU's virt under KVM on Neoverse-N1
cores, virtio over PCIe). Up to four cores (frames go to 1, 2 or 4 of them); IPv4 (its
address by DHCP, or built in); IPv6 (TCP and neighbour discovery) for an image built with
`IP6=`; TSO up to 64 KiB where the card cuts frames into segments (`make NOTSO=1` builds
without, 352 to 404 bytes less); and either pure ARMv8.0-A software crypto or the cores'
AES, PMULL and SHA2 instructions (`CRYPTO=1`, the default for `PLAT=hz`). The `PLAT=hz`
image can be started from Linux by kexec, and is also an EFI application that UEFI firmware
starts directly from a disk (`EFI=1 tools/run-hz.sh` in QEMU; `CRYPTO` and the EFI entry
have not yet been run on a cloud server).

| image (code + data, bytes) | `PLAT=virt`    | `virt`, `CRYPTO=1` | `PLAT=hz`      |
|----------------------------|----------------|--------------------|----------------|
| with its address built in  | 11,232 + 928   | 10,824 + 912       | 11,548 + 916   |
| asking for one by DHCP     | 11,728 + 976   | 11,320 + 960       | 12,044 + 964   |
| and with IPv6              | 12,308 + 1,004 | 11,900 + 988       | 12,624 + 984   |

`PLAT=hz` includes the UEFI header and entry and turns off GICv3 LPIs left behind by kexec
(360 bytes in all), and seals and hashes with the cores' own instructions, which is 408
bytes of code and 16 of data less than software crypto (`make PLAT=hz CRYPTO=0`:
11,956 + 932, 12,452 + 980, 13,032 + 1,000).

An optional `PLAT=rpi4` target (`build/kernel8.img`: 11,128 + 1,048, 11,624 + 1,096,
12,160 + 1,120) builds for the Raspberry Pi 4 (BCM2711, Cortex-A72 without crypto
extensions, `GENET` v5 Ethernet without TSO); its driver is unit-tested against RAM-backed
registers in `make test`, but the image has not been run on a physical Pi 4.

## Build

Needs `aarch64-linux-gnu-` binutils, Python 3 with `cryptography`, and a checkout of
[k15](https://github.com/FileSherlock/k15) next to this one (`../k15`, or `K15=`).

```bash
make                                             # -> build-virt/kernel8.img (QEMU virt, DHCP)
make CRYPTO=1                                    # the same, with AES, PMULL and SHA2 instructions
make IP=10.0.2.15 IP6=fd00:15::15 NAME=example.org SITE=www   # built-in IPv4 + IPv6
make PLAT=hz IP=203.0.113.7 NAME=203.0.113.7 CERT=cert-hz     # -> build-hz/, for an ARM64 server
make PLAT=rpi4 IP=192.168.1.50 NAME=example.org  # -> build/kernel8.img for a Pi 4 (untested)
```

Without `IP=` the image asks a DHCP server for its address, and asks to keep it when half
its lease is over. With it the address is built in, and the image has nothing of DHCP
(about 500 bytes less).

## Run

```bash
tools/run.sh             # QEMU: https://127.0.0.1:8443/, http://127.0.0.1:8080/
python3 tools/smoke.py   # end-to-end check, from another terminal
make test                # unit tests in QEMU (eight images, 80 s; includes GENET on RAM registers)
tools/run.sh -smp 4      # four processors (tools/run-hz.sh takes it too)
unshare -Urn tools/tap.sh python3 tools/tsocheck.py   # on a tap: does the card get frames to cut?
unshare -Urn tools/dhcptest.sh   # the DHCP client (of an image without IP=), over tap
tools/run-hz.sh          # the hz image in QEMU as the server has it: 127.0.0.1:9443, :9080
EFI=1 tools/run-hz.sh    # the same image, started by UEFI firmware (AAVMF) from a disk (tools/efidisk.py)
python3 tools/lpicheck.py   # the hz image leaves the interrupt controller's ITS and LPIs off
HZ=203.0.113.7 tools/hz.sh   # the hz image on that server (kexec, as root over ssh), then checks
```

On Hetzner Cloud: a CAX server (ARM64) with Debian and your SSH key for root.
`HZ=<its IPv4> tools/hz.sh` builds the image for that address, starts it from Debian by
kexec and checks it (`IP=` in front: it asks Hetzner's DHCP server instead; `IP6=<one of the
server's /64>`: IPv6 as well); `hcloud server reset <name>` brings Debian back. (Of some
70 starts by kexec on one day, one never answered: a core busy and nothing else, and
whether it was Linux or the image is not known. `hz.sh` says so after 90 seconds; a reset
and a new start bring it back.)
`tools/hzload.sh` asks it from a second server in the same location, and `tools/armfree.py`
says whether Hetzner (or Oracle) has an ARM server to give at all.

Without Debian and kexec (tested in QEMU under AAVMF with `EFI=1 tools/run-hz.sh`, not yet
on a server): the image is an EFI application as well, and `tools/efidisk.py` makes a disk
of a megabyte that UEFI firmware starts it from. `HZ=<its IPv4> tools/hz.sh disk` writes
that over the server's own disk by way of Hetzner's rescue system (its header says what to
do before and after); from then on a reset starts the image anew, and a snapshot of the
server is the image as an appliance. It wants 898 MiB of memory in one piece, and Secure
Boot off (the file is not signed).

Measured on a CAX21 (four cores, 2026-12-08), asked by two x86 servers in the same location
(20 cores between them: one of 8 is the limit itself at 12,000 handshakes a second):

| a second                      | one core | four cores |
|-------------------------------|----------|------------|
| TLS handshakes                | 3,790    | 15,200     |
| requests on kept connections  | 97,300   | 186,000    |
| plain HTTP connections        | 77,000   | 77,000     |

and 20,000 connections open at once, each of them served while the others ask. Handshakes
are the cores' work and go up with them. The other two are frames through the card's one
queue each way, and stop there.

Large responses on kept connections, in megabytes a second (`tools/hzload.sh big`: curl on
one of the x86 servers, 15 seconds each; four cores):

|                                   | `NOTSO=1` | with TSO |
|-----------------------------------|-----------|----------|
| 1 MiB file, 1 client              | 47        | 82       |
| 1 MiB file, 8 clients             | 167-260   | 358      |
| 1 MiB file, 64 clients            | 315       | 364      |
| 40 KB file, 64 clients            | 295       | 360      |
| 1 MiB file, 64 clients, over IPv6 | 262       | 361      |

With TSO a megabyte is 23 frames for the card instead of 744, and what is left is sealing
it: AES-GCM without the CPU's AES instructions, 20 instructions a byte, about 82 MB/s a
core. (The line is not the limit: Debian on the same server sends 9 Gbit/s on one
connection, 15 on four.) The rates of the first table are the same with and without it.

All of these were measured with software crypto (`CRYPTO=0`). What `PLAT=hz` builds now uses
the cores' AES, PMULL and SHA2 instructions: in QEMU sealing is 4.21 instructions a byte
instead of 20.5, and a handshake 493,000 instead of 669,000 (not yet measured on a server).

On a Raspberry Pi 4 (untested on hardware): `make PLAT=rpi4 ...`, then copy `start4.elf`,
`fixup4.dat` and `bcm2711-rpi-4-b.dtb` from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) `boot/` and
`build/kernel8.img` to a FAT32 SD card, with a `config.txt` of `arm_64bit=1`,
`kernel=kernel8.img`, `enable_uart=1`.
