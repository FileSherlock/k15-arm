# k15-arm

[k15](https://github.com/FileSherlock/k15), the 15 KB bare-metal HTTPS operating system,
ported to AArch64: hand-written assembly for TCP, TLS 1.3 (X25519, ECDSA P-256,
AES-128-GCM) and a static site, in about 12 KB.

![k15 next to nginx on the same Raspberry Pi 4: 5,700 against 1,550 new TLS 1.3 connections a second, 208,900 against 44,500 requests a second on kept connections](docs/pi4.png)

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
| with an address of its own | 11,304 + 1,032 | 10,896 + 1,016     | 11,620 + 1,020 |
| asking for one by DHCP     | 11,804 + 1,084 | 11,396 + 1,068     | 12,120 + 1,064 |
| and with IPv6              | 12,392 + 1,088 | 11,984 + 1,072     | 12,708 + 1,076 |

(The data counts the descriptor and the test certificate's chain, the site apart. Reading
what differs between images from the descriptor costs 72 to 84 bytes of code, and 6
instructions a request; a handshake, a segment and a frame take what they took.)

`PLAT=hz` includes the UEFI header and entry and turns off GICv3 LPIs left behind by kexec
(360 bytes in all), and seals and hashes with the cores' own instructions, which is 408
bytes of code and 16 of data less than software crypto (`make PLAT=hz CRYPTO=0`:
12,028 + 1,036, 12,528 + 1,080, 13,116 + 1,092).

An optional `PLAT=rpi4` target (`build/kernel8.img`: 11,376 + 1,152, 11,876 + 1,204,
12,420 + 1,212) builds for the Raspberry Pi 4 (BCM2711, Cortex-A72 without crypto
extensions, `GENET` v5 Ethernet without TSO); its driver is unit-tested against RAM-backed
registers in `make test`, and the image has run on a Pi 4 Model B (DHCP or an address built
in, four cores, the site over TLS 1.3), where it makes nearly four times the new TLS
connections of nginx on Raspberry Pi OS and nearly five times the requests (the picture
above; `docs/status.md`).

## Build

Needs `aarch64-linux-gnu-` binutils, Python 3 with `cryptography`, and a checkout of
[k15](https://github.com/FileSherlock/k15) next to this one (`../k15`, or `K15=`).

```bash
make                                             # -> build-virt/kernel8.img (QEMU virt, DHCP)
make CRYPTO=1                                    # the same, with AES, PMULL and SHA2 instructions
make IP=10.0.2.15 IP6=fd00:15::15 NAME=example.org SITE=www   # an IPv4 address of its own + IPv6
make PLAT=hz IP=203.0.113.7 NAME=203.0.113.7 CERT=cert-hz     # -> build-hz/, for an ARM64 server
make PLAT=rpi4 IP=192.168.1.50 NAME=example.org  # -> build/kernel8.img for a Pi 4
```

Without `IP=` the image asks a DHCP server for its address, and asks to keep it when half
its lease is over. With it the address is its own, and the image has nothing of DHCP
(about 500 bytes less).

### The system and the image

An image is made in two steps, and only the first one assembles anything:

1. **The system** (`make system`: `$(B)/system.bin`): the code and its constants. It is the
   same, byte for byte, for every site, certificate, key and address, and holds no secret.
   There is one for each variant: the platform, an address of its own or DHCP (`IP=` given
   or not, or `FIXIP=1`), IPv6 or none (`IP6=`, or `V6=1`), and options such as `CRYPTO`.
2. **The image** (k15's `tools/mkimage.py`, which `make` runs): the system, and behind its last
   byte the descriptor, the key, the certificate chain and the site. Nothing of the system
   changes (for `PLAT=hz` one header field: the PE section's `SizeOfRawData`).

The descriptor (`src/os.s`: `D_...`, and `mkimage.py`) is 80 bytes of numbers the
code reads at run time from `x27`: the addresses, where the site and its tables are, the
answer of port 80, how long the chain is and how large a handshake buffer, and the two
numbers the boot code needs to move the data and find the BSS (`ROLAST`, `BSSOFF`). All
of it is read-only data in the blocks that are never executed, as the site and the key
always were: W^X is as before. The code ends where it always did, so
DHCP and IPv6 are still left out of a system that does not have them.

```bash
make systems     # systems/{hz,rpi4}-{dhcp,fixed}[-v6].bin and SHA256SUMS: what k15-studio ships
python3 ../k15/tools/mkimage.py SYSTEM build-hz/k15 IMAGE [-4 IPV4] [-6 IPV6]   # an image of a shipped system
python3 ../k15/tools/mkimage.py verify SYSTEM IMAGE   # IMAGE is SYSTEM byte for byte, and what follows it
```

`make systems` makes every system with the defaults alone, whatever the environment or the
command line says (`TEST`, `CAP`, `KEYLIFE`, `DEBUG`...: a system made with any of them says
so in its last 16 bytes, and `mkimage.py shipped` refuses it before a sum is written). Every
image comes with `$(B)/made` (k15's `tools/made.py`): the commit, the
assembler, the system's variant, defines and hash, what the descriptor says, the chain's
hash, how the site was packed, and the hashes of the image without its key.

`build-hz/k15` stands for any folder where k15's `tools/gen.py` and `tools/pack.py` wrote
(`gen.inc`, `regs.inc`, `site.inc`, `site.bin`). `mkimage.py` refuses what the system cannot
take: an address for a system that asks by DHCP, none for one that has its own, a chain or
a port-80 answer that is too long, or an image too large for the memory. What port 80 says
may be 262,143 bytes at most, one less than `pack.py` allows: the code finds how much of an
answer is built in the low 18 bits of its end (`P80=redirect` is a few hundred bytes).
`verify` checks the image against its system byte for byte (but the hz PE header's
`SizeOfRawData`), and behind it what the tool makes: every number of the
descriptor and the site's tables that the system reads through leads inside the site (port
80's answer, the responses, their heads, forms, 304s and ETags, the paths' records; the path
table has an empty place), the certificate chain is `gen.py`'s and its first certificate is
for the key, and memory, addresses and the handshake buffer are as the length, the variant
and the chain make them. `make` runs the same check on what it makes. `make test` changes an
image in 24 ways (k15's `tools/verifytest.py`), each of which must be refused.

Every option, test and tool is in `docs/commands.md`; how it is put together in
`docs/internals.md`; what was tested and measured, and what is left, in `docs/status.md`.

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

On a Raspberry Pi 4: `make PLAT=rpi4 ...`, then copy `start4.elf`,
`fixup4.dat` and `bcm2711-rpi-4-b.dtb` from
[raspberrypi/firmware](https://github.com/raspberrypi/firmware) `boot/` and
`build/kernel8.img` to a FAT32 SD card, with a `config.txt` of `arm_64bit=1`,
`kernel=kernel8.img`, `enable_uart=1`, `force_turbo=1` (without the last the firmware
lowers the clock a minute after the start, to about a third; `arm_boost=1` as well is
1.8 GHz in place of 1.5: a tenth more, and 8 degrees warmer under load).

## License
k15-arm is free software under the GNU Affero General Public License, version 3
([LICENSE](LICENSE)). Copyright (C) 2026 FileSherlock. It comes with no warranty.
