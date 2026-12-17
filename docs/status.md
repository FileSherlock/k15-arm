# k15-arm: what works, what was measured, what is left

The whole account, with its numbers and dates.

## Status (2026-12-08; the tools: 2026-12-12; the Pi 4: 2026-12-17)

- **Works in QEMU** (`PLAT=virt`, virtio-net): boot into W^X page tables, ARP, TCP with SYN
  cookies and retransmission, TLS 1.3 (X25519, ECDSA P-256, AES-128-GCM), the static site,
  the port-80 page. `make test` (eight images, 76 runs of a group: 16, 18 in the one with
  DHCP and IPv6, `build-testx`, the six that TSO makes another in two built with
  `NOTSO=1`, 16 and 13 in two built with `CRYPTO=1`, and the Pi's card's in two made for
  the Pi) and `tools/smoke.py` pass; so do k15's `sitecheck.py`, `abuse.py`,
  `hellofuzz.py`, `load.py`, `churn.py`, `acktest.py` (also with loss and reordering
  between them and the guest), on 1, 2 and 4 processors.
- **Asks for its address** (DHCP, `dhcp.s`): the default. `make IP=a.b.c.d` builds the
  address in, and then the image has nothing of DHCP: the sizes below are that image's,
  and DHCP is 496 bytes of code and 40 of data more (k15's: 514). Only the first processor
  asks (`dhask` in `poll`; UDP goes to its ring: `rput`). Passes with QEMU's server
  (`tools/run.sh`, `smoke.py`), k15's `dhcptest.py` and dnsmasq with a renewal
  (`tools/dhcptest.sh`), Hetzner's server, and its group of `make test`.
- **IPv6, for an image built with an address** (`make IP6=...`; without one the image is
  the same to the byte): `tcp6` (`ip6.s`) makes of a frame of TCP over IPv6 the
  IPv4-shaped one all of `tcp` knows (the client's 16 bytes at 14..25 and 30..33, `P_IP` =
  32 bits of their keyed hash: `find6`; for `drain`, of the frame as it came: `prf6`);
  `tcp_seg` answers the way the frame came, 1,220 bytes a segment at most; `nd` answers a
  neighbour's solicitation. 536 bytes of code + 24 of data (k15's: 752, with TSO's part).
  `T_VAIN` is the frame's byte 13 there, not 22. An image that waits for its IPv4 address
  answers on IPv6 meanwhile. Passes k15's `v6test.py` and `taprunc.sh` (`V6=1`), and curl
  with loss and reordering, on a tap (`tools/tap.sh`); on Hetzner through its router.
- **Up to four processors** (`poll.s` has the story; 580 bytes on the Pi): the first
  empties the card into a ring for each (`drain`, `rput`: whose frame it is says `prf` of
  its addresses and ports), each handles its own; the transmit queue has a lock
  (`TXLOCK`), a slot changes hands by one compare-and-swap against one atomic exchange
  (`.Lmake` in `tcp`, `hold`). In QEMU (`-smp 1..4`, virt and hz): k15's checks,
  `tools/cputest.py`, `tools/racetest.sh`. What one processor reads of another's is
  ordered by `stlr`/`ldar`/`ldaxr`, each with its reason in a comment: QEMU on x86 shows
  none of that; real ARM cores have run it (below), which is a test, not a proof.
- **TSO, where the card cuts frames** (virtio: `PLAT=virt`, `hz`; the Pi's cannot, and its
  image has nothing of it; `make NOTSO=1`: none on virtio either): `sendrun` (send.s) seals
  the records the client takes, up to 64 KiB of them, into one frame of the processor's own
  (`BIGS` = 8 buffers of 64 KiB, the second megabyte of its BSS, in a circle; one is free
  when the card has sent as many frames as were queued since it went out: the queue's own
  two counts, read without the lock, the comment there says why that holds), `tcp_seg`
  (bit 16 of w6: the bytes lie in the caller's frame) puts the card's 12 bytes in front,
  and the card cuts it a record a segment. `TSO` (os.s, a byte for each processor) says
  which way the card cuts, in the bits of a frame's byte 12 (bit 3: IPv4, bit 7: IPv6), so
  `tcp`'s pump asks with one `and`; it sends such a frame by k15's rule (a third of what
  may be on its way, or the response's end). 352 bytes of code on virt (396 with IPv6), 360
  on hz (404), no data. On a tap (`tools/tsocheck.py`) 1 MiB is 23 frames, not 744; k15's
  checks pass with it, also with loss and reordering, on 1, 2 and 4 processors.
- **AES, PMULL and SHA2 instructions, where the processor has them** (`CRYPTO`: the default
  for `PLAT=hz`, `make PLAT=hz CRYPTO=0` builds without; `make PLAT=virt CRYPTO=1`; no image
  for the Pi, whose cores have none): AES by `aese`/`aesmc`, a round for each key as it
  comes from memory; GHASH by six 64-bit `pmull` (four for the product, two to fold it);
  SHA-256 by `sha256h`/`sha256h2` and the two that make the words. No S-box, no `sboxinit`,
  no table of H's multiples: 408 bytes of code and 16 of data less. The assembler knows the
  instructions only inside those blocks (`.arch_extension crypto`). `make test` runs
  everything in such an image too, and in every image that `seal`, `open`, `sha256`, `hmac`
  and `keys` take as many instructions whatever keys and bytes they are given (`steady` in
  test/unit.py); k15's checks and `acktest.py` (with loss and reordering too) pass with it
  on 1 and 4 processors, and `dhcptest.sh` and `racetest.sh`. In QEMU only: never on a real
  Neoverse-N1 (no check at boot: a processor without them faults at the first, and resets).
- **Runs on a Raspberry Pi 4** (Model B, 1 GiB; 2026-12-17, firmware 1.20260915, started
  over the network by its bootloader): the firmware's hand-over, RNG200,
  the firmware's MAC address, GENET and the PHY, all four cores
  (`apspin`, GO), DHCP from a home router, and the site over TLS 1.3 and the port-80 page:
  `rpi4-dhcp.bin` as `make systems` makes it, ten requests in a row answered. One bug, which
  `make test` could not show (its card's registers are RAM): `nicinit` wrote each
  descriptor's first two words with one `stp`. GENET takes no pair: where the descriptor is
  8-aligned (every second one, of 12 bytes) the address was lost, and the card sent from,
  and received into, what the firmware had left there. Every second frame never went out
  (each DHCP REQUEST among them) and every second came in elsewhere. A word at a time now,
  and `drain` reads them so too. Found with `DEBUG=1`, a mark after each step of `setup` and
  a print of the descriptors as the card has them. `rpi4-fixed.bin` too (the same day): its
  address built in, the site verified against its CA, port 80 sending to https://. Not yet
  seen there: the watchdog reset, IPv6, a DHCP renewal, the rates.
- **Runs on Hetzner Cloud ARM64 servers** (`PLAT=hz`): a CAX is QEMU's virt under KVM on
  Neoverse-N1 cores, entered at EL1 by kexec from its Debian (`tools/hz.sh`). On a CAX21
  (4 cores, 2026-12-08), asked by two x86 servers in the same location (`tools/hzload.sh`;
  one of 8 dedicated cores is not enough: it is the limit at 12,000 handshakes/s): all
  four at work (`hcloud server metrics --type cpu`: 400), k15's checks, also under load
  from other processes, 20,000 connections open at once and each served, its address
  from Hetzner's DHCP server, IPv6 through Hetzner's router, slots changing hands between
  the cores (`tools/handover.py`, `CAP=32 IDLE=1`). Its card cuts frames over IPv4 and IPv6
  (seen at a client: frames of up to 64 KiB arrive whole between two of Hetzner's servers)
  and has one queue pair (no `MQ`). A second:

  |                              | one processor | four   |
  |------------------------------|---------------|--------|
  | TLS handshakes               | 3,790         | 15,200 |
  | requests, kept connections   | 97,300        | 186,000|
  | plain connections (port 80)  | 77,000        | 77,000 |

  (Handshakes are the processors' work. The other two are frames through the one queue
  each way. One processor alone reaches the plain rate, with all the work its own, so the
  limit there is probably the host's side of the queue and not `drain`: not measured.)

  Large responses on kept connections (`tools/hzload.sh big`: curl on one x86 server, 15
  seconds each), megabytes a second, four processors:

  |                                   | `NOTSO=1` | TSO |
  |-----------------------------------|-----------|-----|
  | 1 MiB file, 1 client              | 47        | 82  |
  | 1 MiB file, 8 clients             | 167-260   | 358 |
  | 1 MiB file, 64 clients            | 315       | 364 |
  | 40 KB file, 64 clients            | 295       | 360 |
  | 1 MiB file, 64 clients, over IPv6 | 262       | 361 |

  (One client is one processor's: with TSO its limit is sealing, 20 instructions a byte
  without AES instructions; four of them make the 360. The line is not it: Debian on the
  same server sends 9 Gbit/s on one connection (`iperf3`), 15 on four. A connection is one
  processor's, so 8 clients may leave a processor idle. The other rates are the same with
  and without.)

  (All of it measured with the image of that day: started by kexec, sealing with the
  software AES. What `PLAT=hz` builds now, `CRYPTO` and the EFI entry, has not been on a
  server.)
- **Starts from a disk, without Linux** (`PLAT=hz`; in QEMU under AAVMF, not yet on a
  server): the image is an EFI application too. Its PE header lies in and behind the Image
  header (hzstart.s: code0 is "MZ", the PE header begins in the Image's reserved words) and
  tells the firmware that the image is RAMSZ of memory on a 2 MiB boundary (SizeOfImage,
  SectionAlignment: BASE, and nothing of the firmware's in what is ours). `efi` (efi.s,
  last in `.text`: EDK2 lets nothing of an image's first page be executed) leaves the boot
  services, cleans the code's block out of the cache, turns the MMU off and goes on at
  `apstart` as a kexec enters it. 360 bytes: 164 of header, 144 of `efi`, and the 52 of the
  next point. `tools/efidisk.py` makes the disk (GPT, one EFI system partition, FAT12, 16 or
  32 as the size asks, `EFI/BOOT/BOOTAA64.EFI`: 1 MiB and a little with a small site),
  `EFI=1 tools/run-hz.sh` starts it (AAVMF 2025.11; virtio-scsi, the cards behind root
  ports, 1 to 4 processors, BASE above 4 GiB), `tools/hz.sh disk` writes it over a server's
  disk from Hetzner's rescue system (never tried). It needs RAMSZ + 2 MiB free in one piece
  (not on a machine of 1 GiB), EL1, and Secure Boot off (it is not signed). Started that
  way, a fault's reset starts the image again, not Debian.
- **The GIC's LPIs off** (`PLAT=hz`, hzstart.s, behind the MMU): where the first
  redistributor's LPIs are on (a Linux before us: kexec), the ITS is turned off and told it
  has no tables, and every redistributor that there are no LPIs: the host writes into those
  tables, in RAM that is ours by then, whenever it stops the machine (a snapshot, a
  migration). `python3 tools/lpicheck.py`: with QEMU's ITS (TCG) and test/lpion.s as that
  Linux, and no fault without an ITS or with a GIC of version 2. KVM's ITS takes the same
  writes by its source: not yet seen there.
- **Size:** Pi image 11,204 bytes of code + 1,156 of data (+ the site; the data has the
  descriptor and the chain) with an address of its own; 11,704 + 1,200 as it asks for one;
  12,248 + 1,208 with IPv6 too (virt, which has TSO: 11,304 + 1,032, 11,804 + 1,084,
  12,392 + 1,088; with `CRYPTO=1`: 10,896 + 1,016, 11,396 + 1,068, 11,984 + 1,072; hz,
  which has TSO, `CRYPTO` and the EFI entry: 11,620 + 1,020, 12,120 + 1,064, 12,708 + 1,076;
  with `CRYPTO=0`: 12,028 + 1,036, 12,528 + 1,080, 13,116 + 1,092). The descriptor's reads
  cost 72 to 84 bytes of code over what was assembled with the site, and 6 instructions a
  request. `tcp` 2,472, `handshake` + `hrrmsg` 916. **Speed** (`make bench`: instructions, in QEMU;
  in brackets with `CRYPTO=1`): a handshake 668,666 [492,834] (+ 133,066 for its nonce,
  `stock`, while idle), 20.5 [4.21] a byte to seal 16 KiB; a frame of 60 bytes from the
  card into a ring 50, out of it 14; `sendrun` with 64,800 bytes for the card to cut
  1,352,972 (20.9 a byte) [282,377 (4.36)], `sendseg` with 1,440 31,098 (21.6) [7,307
  (5.07)]. (A field multiplication as one row called four times, shared with `fmont` and
  `fred`, is 248 bytes less and a handshake 818,484 [642,652]: not taken.)

## What is left

1. The Pi 4 beyond its first run (above): IPv6, the watchdog
   reset (a fault, or a stuck draw), many clients at once and a day's uptime. (The two
   index registers get 0x10000 after 0xffff from us, as from U-Boot's transmit side; Linux
   masks. Frames shorter than 60 bytes count on the MAC's own padding: a SYN-ACK is 58.)
2. Requests on kept connections stop at 1.9 times one processor's, plain connections at
   one's (the table above): probably the host's side of the one queue pair (see there),
   else the first processor's `drain`. More queues (virtio's `MQ`) would answer either,
   but Hetzner's card offers none.
3. DHCP on a real network over days: a renewal has only been seen with dnsmasq in QEMU
   (Hetzner's leases are long).
4. Speed on the Pi: not measured. A frame is built in cached memory now (`TXF`) and
   copied once into the card's block, the lock held for the copy alone (before: its headers
   were made and its bytes copied and summed there, under the lock; records were sealed in
   cached memory then too).
5. `PLAT=hz` on a server: none of the following has been seen there, only in QEMU. The
   image with `CRYPTO` on a real Neoverse-N1, and what it does to the rates above (sealing
   was the limit). A kexec of the image with the PE header in front (kexec-tools knows an
   Image by its magic alone). The start from the disk under Hetzner's firmware
   (`tools/hz.sh disk`; only AAVMF 2025.11 has taken the header), where `efi`'s `dc cvac`
   and the MMU going off meet real caches for the first time. The LPI writes against KVM's
   ITS.
6. `PLAT=hz` on another host's ARM servers (Oracle's Ampere A1): never tried. (`cpus`
   asks PSCI for processors 1 to 3 by those numbers, which is KVM's and the Pi's way of
   numbering them; a machine that numbers them otherwise stays at one.)
7. `PLAT=hz`: of some 70 starts by kexec on 2026-12-08 one never answered: one core busy
   for two hours and nothing else, and no Debian by itself (so `reset` was not reached, or
   did nothing). Not found again in 52 starts as soon as ssh answered, 40 of them with an
   image that would have said on the host's CPU graph whether it was entered at all and
   whether it waited for the generator (`vdraw` waits without end). Linux's kexec or the
   image: not known. `hz.sh wait` says so after 90 s; a reset and a new deploy.
8. `PLAT=hz`, known and left for the bytes: `efi` does not look at what GetMemoryMap says
   (a map of more than 32 KiB, some 680 entries: it asks again without end) nor whether
   BASE + RAMSZ lies below 1 TiB (all `apstart` maps); the redistributors are taken to be
   0x20000 apart (GICv3 without VLPIS: what KVM shows a guest). test/drv.s's `tgcard` plays
   the card with plain `str`: in order under QEMU on x86, not promised on an ARM host.
9. `PLAT=hz`: 15 instructions of `_start` and `apstart` could lie in fields of the PE header
   that EDK2 never reads (60 bytes). Left until a real firmware has taken the plain header.
