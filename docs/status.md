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
- **A processor with nothing to do rests** (the Pi and virt; not hz; 2026-12-18): a turn of
  `poll` that found no frame, nobody's timer due among fewer than 256 who wait (`NAPQ`) and
  no signature to prepare ends in a `nap`, 38 us at most. On a Pi that is a `wfe`, which the
  counter's event stream ends (`CNTHCTL_EL2`: bit 10 of 54 MHz; `apstart`), with no
  interrupt set up: 32 bytes. QEMU has no event stream and its `wfe` does not wait, so virt
  waits with `wfi` for the EL2 timer's interrupt, masked, through the GIC (88 bytes): the
  same turns, the same 38 us, and a host that shows it. Before, every processor that takes
  frames ran its loop without rest: a Pi 4 at full power with nobody asking. **Not seen
  on a Pi**: that the stream ends a `wfe` in EL2 there (the architecture says so; a Pi where
  it did not would answer nothing: `make NAPQ=0` is the image without the nap, to tell),
  the temperature and the power with and without. In QEMU (virt, `NOTSO=1`, no `CRYPTO`: what
  a Pi's image has but for the card; k15's `bench.c` over a tap, a 16-core x86 host, 8 s
  each; the host's CPU is QEMU's, in percent of one core):

  | four processors              | no nap (`NAPQ=0`)  | nap               |
  |------------------------------|--------------------|-------------------|
  | nobody asks: host CPU        | 368                | 108               |
  | handshakes, one at a time    | 616/s, 1.47 ms     | 588/s, 1.58 ms    |
  |   host CPU                   | 366                | 174               |
  | requests, one kept connection| 7,240/s, 0.13 ms   | 5,707/s, 0.18 ms  |
  | handshakes, 64 at a time     | 3,039/s            | 2,936/s           |
  | requests, 64 kept connections| 36,800/s           | 36,200/s          |
  | plain connections, 64        | 19,300/s           | 19,400/s          |

  (The times are medians, connect to last byte. One processor: host CPU 100 and 45 with
  nobody asking; 670 and 655 handshakes a second one at a time, 8,950 and 8,260 requests;
  under load the same. Two runs of the loaded rows differ by 5%. The 108 is QEMU's price
  for 26,000 wakes a second on each processor, not the guest's work: a turn that naps is
  some hundred instructions.) What a nap costs is what it is: a frame waits up to 38 us
  for the first processor to look at the card, and up to 38 more in another's ring: 50 us
  a request here. `make test`, `smoke.py`, k15's `sitecheck.py`, `abuse.py`, `hellofuzz.py`,
  `load.py`, `acktest.py` and `rtttest.py` pass with it, on 1 and 4 processors.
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
- **Says what it is doing, where asked to** (`make MON=1`, the variant `-mon`; mon.s;
  2026-12-18): the first processor makes eleven numbers anew once a second, and `respond`
  writes them in hex over the end of what port 80 says to everyone, into a line of zeros
  that k15's `pack.py` leaves there (`MON=1` goes with `P80=redirect`: the redirect gets a
  body, `k15 ` and 128 digits; `mkimage.py` refuses an image without it for such a system,
  and `verifytest.py` has the two cases): processors that take frames, seconds since the
  last reset, a Pi's temperature and what its firmware says of throttling (too little
  voltage, the clock capped, throttled, now and since the start), each processor's naps
  (how busy it is: an idle one naps 26,367 times a second), handshakes, requests answered,
  frames lost to a full ring. `tools/mon.py HOST` prints them, and rates between two looks.
  No packet has a part in it but by being counted; nothing of a request is in the
  answer, it is the same for everyone, and it is not sealed, so a resend may differ. What
  it gives away, to whoever reaches port 80: how busy the site is. The firmware is asked
  without waiting: a second takes the answer to the question of the second before
  (mailbox tags 0x00030006 and 0x00030046, one message of 48 bytes in the card's block).
  336 bytes on a Pi (232 on virt, which asks no firmware); the plain systems are the same
  bytes as without it, hz's too. SYSID says the variant in the upper half of its first
  word (`VMORE`), which k15's `mkimage.py` now reads. In QEMU: the numbers over port 80 on
  4 processors (1,764 handshakes a second shown while `bench.c` counted 1,778; an idle
  processor reads 30% busy there, QEMU's naps being longer than 38 us), and `test_mon` in
  the Pi's test image, where the mailbox is RAM and the test is the firmware.
  k15-studio does not make such images yet.
- **Both ran on the Pi 4** (2026-12-18; `make PLAT=rpi4 MON=1`, by DHCP, started over the
  network): it comes up, so the event stream ends a `wfe` in EL2 there; each processor
  naps 25,200 times a second with nobody asking (`mon.py`: busy 0% on all four), and the
  firmware says 39.4 C, no throttling, after seven minutes (in the open, no case, a room
  at home). The same image with `NAPQ=0`, started the same way: 50 to 51 C after seven
  minutes (48.6 C 14 s after its start): the nap is 11 degrees. `smoke.py` passes against it. The first
  rates from there (k15's `bench.c` on this network's PC, 8 s): 750 to 990 handshakes a
  second with 64 at a time (the processors 80 to 94% busy, 42 C after 10 s), 620 one at a
  time (median 1.19 ms, the processors 12% busy), no frame lost. It does not answer a ping.
- **Energy Efficient Ethernet off (genet.s, 56 bytes):** the Pi's PHY offers it from power-on.
  With it, of requests that follow an answer at once, one in 250 was lost on the way in and
  came again after the client's 200 ms (plain port 80 too; none with 2 ms between them; the
  PC's own EEE on or off made no difference; Raspberry Pi OS, which has EEE on, lost one in
  400 the same way on the same Pi and cable, and none with `ethtool --set-eee eth0 eee off`): 1,100 to 1,280 requests a second on one kept
  connection. Without the offer: none of 12,000, and 6,600 to 8,800 a second; 725 handshakes
  a second with 64 or 512 at a time, 450 to 650 one at a time, 78,000 to 90,000 requests on
  kept connections (bench.c, 15 s a row).
- **Next to Raspberry Pi OS and nginx, on the same Pi 4, card slot and cable** (2026-12-18/19;
  Raspberry Pi OS Lite trixie, Linux 6.18, nginx 1.26.3 with OpenSSL 3.5.10 and k15's
  `bench/nginx.conf`, four workers, the same page and certificate; `bench.c` on the PC, 15 s a
  row; k15 as `PLAT=rpi4 MON=1`, EEE off in both; k15's columns on 2026-12-19, with a generator
  of each processor's own. k15's clock is 1.5 GHz, `force_turbo=1` in config.txt: what it is
  measured and developed at; `arm_boost=1` as well makes it Linux's 1.8 GHz, for who wants it):
  | | k15 | k15 at 1.8 GHz | nginx (Linux, 1.8 GHz) |
  |---|---|---|---|
  | new TLS 1.3 connections a second, 64 and 512 at a time | 5,700 to 5,810 | 6,360 to 6,520 | 1,520 to 1,550 |
  | the same, one at a time | 828 (1.15 ms) | 890 (1.08 ms) | 366 (2.4 ms) |
  | requests a second on kept connections, 64 at a time | 208,900 (0.25 ms) | 243,700 (0.24 ms) | 44,500 (1.08 ms) |
  | the same, 512 at a time | 199,700 | 232,400 | 41,500 |
  | the same, one connection | 8,670 | 10,570 | 7,200 |
  | warmest under these rows | 56.4 C | 64.2 C | 57.4 C |
  | after a minute of handshakes on all four cores | 60.8 C (64.7 C after three) | 69.1 C | |
  | with nobody asking | 46 to 47 C | 45 to 48 C | 41 to 42 C (at 600 MHz) |
  | memory in use | the 2 MiB a processor, fixed | | 887 MB of 2.8 GB under load (190 MB a worker) |
  | on the card | 14 KB and the firmware's files | | 3.9 GB |
  | from the kernel's start to serving | not timed; it answered 9 s after power | | 20 s (`systemd-analyze`, second start) |
  As Raspberry Pi OS comes (EEE on) it lost the frames k15 lost before the fix: 1,970 requests
  a second on one kept connection, the slowest thousandth 205 ms, and 1 s for some new
  connections.
  What k15 had before (725 handshakes a second, 89,800 requests) was two things, neither
  the processors' work. A handshake took 768 bits straight from the RNG200, which makes
  87 kB a second (`dd` of /dev/hwrng on this Pi) for all four processors: 900 handshakes
  at most. Now each processor has a generator of its own (`rand`, `seed`, curves.s; `DRBG`:
  72 bytes, the Pi only): 2,450 a second. And the firmware lowers the clock a minute after
  the start, to about a third (3,250 to 4,100 in that first minute), unless config.txt
  says `force_turbo=1` (with nobody asking that is 39.4 C). No errors or timeouts in any
  row, never throttled, `smoke.py` passes. `tools/graph.py` draws docs/pi4.png.
- **Size:** Pi image 11,376 bytes of code + 1,152 of data (+ the site; the data has the
  descriptor and the chain) with an address of its own; 11,876 + 1,204 as it asks for one;
  12,420 + 1,212 with IPv6 too (virt, which has TSO: 11,392 + 1,032, 11,892 + 1,084,
  12,480 + 1,088; with `CRYPTO=1`: 10,984 + 1,016, 11,484 + 1,068, 12,072 + 1,072; hz,
  which has TSO, `CRYPTO` and the EFI entry: 11,620 + 1,020, 12,120 + 1,064, 12,708 + 1,076;
  with `CRYPTO=0`: 12,028 + 1,036, 12,528 + 1,080, 13,116 + 1,092). The descriptor's reads
  cost 72 to 84 bytes of code over what was assembled with the site, and 6 instructions a
  request. `tcp` 2,472, `handshake` + `hrrmsg` 916. **Speed** (`make bench`: instructions, in QEMU;
  in brackets with `CRYPTO=1`): a handshake 670,304 [492,834] (+ 133,895 [133,066] for its nonce,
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
4. The `-mon` systems in k15-studio: its Go
   ports of `pack.py` and `mkimage.py` have nothing of `MON` yet (`release.sh` will say
   so), and its page could show what `tools/mon.py` prints.
5. The Pi with and without the nap (`NAPQ=0`) on a USB power meter (its temperature:
   above). Requests on kept connections and large files from there. If a frame's
   38 us in another processor's ring matter: `rput` could `sev` (4 bytes; it wakes every
   processor). A frame is built in cached memory now (`TXF`) and
   copied once into the card's block, the lock held for the copy alone (before: its headers
   were made and its bytes copied and summed there, under the lock; records were sealed in
   cached memory then too).
6. `PLAT=hz` on a server: none of the following has been seen there, only in QEMU. The
   image with `CRYPTO` on a real Neoverse-N1, and what it does to the rates above (sealing
   was the limit). A kexec of the image with the PE header in front (kexec-tools knows an
   Image by its magic alone). The start from the disk under Hetzner's firmware
   (`tools/hz.sh disk`; only AAVMF 2025.11 has taken the header), where `efi`'s `dc cvac`
   and the MMU going off meet real caches for the first time. The LPI writes against KVM's
   ITS.
7. `PLAT=hz` on another host's ARM servers (Oracle's Ampere A1): never tried. (`cpus`
   asks PSCI for processors 1 to 3 by those numbers, which is KVM's and the Pi's way of
   numbering them; a machine that numbers them otherwise stays at one.)
8. `PLAT=hz`: of some 70 starts by kexec on 2026-12-08 one never answered: one core busy
   for two hours and nothing else, and no Debian by itself (so `reset` was not reached, or
   did nothing). Not found again in 52 starts as soon as ssh answered, 40 of them with an
   image that would have said on the host's CPU graph whether it was entered at all and
   whether it waited for the generator (`vdraw` waits without end). Linux's kexec or the
   image: not known. `hz.sh wait` says so after 90 s; a reset and a new deploy.
9. `PLAT=hz`, known and left for the bytes: `efi` does not look at what GetMemoryMap says
   (a map of more than 32 KiB, some 680 entries: it asks again without end) nor whether
   BASE + RAMSZ lies below 1 TiB (all `apstart` maps); the redistributors are taken to be
   0x20000 apart (GICv3 without VLPIS: what KVM shows a guest). test/drv.s's `tgcard` plays
   the card with plain `str`: in order under QEMU on x86, not promised on an ARM host.
10. `PLAT=hz`: 15 instructions of `_start` and `apstart` could lie in fields of the PE header
   that EDK2 never reads (60 bytes). Left until a real firmware has taken the plain header.
