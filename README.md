# k15-arm

[k15](https://github.com/FileSherlock/k15), the 15 KB bare-metal HTTPS operating system,
ported to the Raspberry Pi 4 (BCM2711, Cortex-A72, ARMv8.0-A without crypto extensions).
Hand-written AArch64 assembly: TCP, TLS 1.3 (X25519, ECDSA P-256, AES-128-GCM) and a
static site, in about 12 KB.

Status: serves in QEMU (`-M virt`), and on Hetzner Cloud ARM64 servers (`PLAT=hz`: a CAX,
which is QEMU's virt under KVM on Neoverse-N1 cores; started by kexec from its Linux).
Not yet run on a real Pi 4. What k15 has: up to four cores (frames go to 1, 2 or 4 of
them); IPv4 (its address by DHCP, or built in); IPv6 (TCP and neighbour discovery) for an
image that is built with an address for it, `IP6=`; and, where the card can cut a frame
of up to 64 KiB into segments (TSO: virtio, so in QEMU and on Hetzner; the Pi's cannot),
large responses go out that way.

| Pi 4 image (code + data, bytes) |                |
|---------------------------------|----------------|
| with its address built in       | 11,312 + 1,024 |
| asking for one by DHCP          | 11,808 + 1,064 |
| and with IPv6                   | 12,348 + 1,092 |

The QEMU and Hetzner images have TSO, which is 368 to 412 bytes of code; `make NOTSO=1`
builds them without.

## Build

Needs `aarch64-linux-gnu-` binutils, Python 3 with `cryptography`, and a checkout of
[k15](https://github.com/FileSherlock/k15) next to this one (`../k15`, or `K15=`).

```bash
make IP=192.168.1.50 NAME=example.org SITE=www   # -> build/kernel8.img for the Pi 4
make IP=192.168.1.50 IP6=2001:db8::50 NAME=example.org   # the same, on IPv6 as well
make PLAT=virt B=build-virt                      # the QEMU image
make PLAT=hz IP=203.0.113.7 NAME=203.0.113.7 CERT=cert-hz   # -> build-hz/, for the server
```

Without `IP=` the image asks a DHCP server for its address, and asks to keep it when half
its lease is over. With it the address is built in, and the image has nothing of DHCP
(about 500 bytes less).

## Run

```bash
tools/run.sh             # QEMU: https://127.0.0.1:8443/, http://127.0.0.1:8080/
python3 tools/smoke.py   # end-to-end check, from another terminal
make test                # unit tests in QEMU
tools/run.sh -smp 4      # four processors (tools/run-hz.sh takes it too)
unshare -Urn tools/tap.sh python3 tools/tsocheck.py   # on a tap: does the card get frames to cut?
unshare -Urn tools/dhcptest.sh   # the DHCP client (of an image without IP=), over tap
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
kexec and checks it (`IP=` in front: it asks Hetzner's DHCP server instead; `IP6=<one of the
server's /64>`: IPv6 as well); `hcloud server reset <name>` brings Debian back. (Of some
70 starts by kexec on one day, one never answered: a core busy and nothing else, and
whether it was Linux or the image is not known. `hz.sh` says so after 90 seconds; a reset
and a new start bring it back.)
`tools/hzload.sh` asks it from a second server in the same location, and `tools/armfree.py`
says whether Hetzner (or Oracle) has an ARM server to give at all.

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
