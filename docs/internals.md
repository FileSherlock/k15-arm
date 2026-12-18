# k15-arm: how it is put together

## Toolchain and layout

- `toolchain/`: unpacked Ubuntu `binutils-aarch64-linux-gnu` 2.46 (`-march=armv8-a`, so
  the assembler rejects `aese`, 64-bit `pmull`, `sha256h`, and LSE atomics; the `CRYPTO`
  blocks of aesgcm.s and sha.s switch the first three on for themselves, and off again).
- `src/os.s`: shared equates, memory/struct layout, the conventions, `.rodata` (`robase`:
  said first so that `LABEL - robase` is a number, linked behind `codend`), then `.include`s
  the subsystem `.s` files in image order:
  - `start.s`, `setup.s`, `poll.s` — boot, EL2 W^X page tables, tables, the other
    processors' start (`cpus`, `apgo`), the polling loop, the rings (`rput`; `bdrain` is a
    macro there and lies at the end of the card's file, where `txwait` falls into it;
    `ringn`, `ringd` are macros in `os.s`, where test/drv.s finds them too)
  - `genet.s` (Pi 4) or `virtio.s` (`PLAT=virt`) — the card: `nicinit`, `drain`, `txbuf`,
    `txgo`, `txkick` (interface in `poll.s`)
  - `PLAT=hz`: `hzstart.s` (`_start` at EL1, behind an arm64 Image header that is a PE
    header too) instead of `start.s`; `vpci.s` (virtio-net on PCIe, and `vdraw`: virtio-rng
    for `rand`); `efi.s` (`efi`: the way in from UEFI firmware; last in `.text`)
  - `tcp.s`, `ip6.s`, `dhcp.s`, `seg.s`, `conn.s`, `timer.s` — network & TCP stack
  - `tls.s`, `request.s`, `send.s` — TLS 1.3 & HTTP static-site serving
  - `sha.s`, `curves.s`, `aesgcm.s` — constant-time crypto & RNG
  - `debug.s` — only with `DEBUG=1`
- `tools/`: `run.sh`, `smoke.py`, `sizes.py`, `ecgen.py` (`ec.inc`: the curves'
  public constants and programs), `hz.sh` (deploy to and check a Hetzner server), `hzload.sh` (ask
  it from a second server there: rates, checks under load, IPv6, `handover.py`),
  `armfree.py` (is there an ARM server to be had, at Hetzner or Oracle: they are scarce),
  `run-hz.sh` (the hz image in QEMU; `EFI=1`: from a disk, under AAVMF), `efidisk.py` (that
  disk), `lpicheck.py` (the GIC's LPIs), `tap.sh` (the image on a tap interface, for k15's
  tools; `SMP=n`, `LOSS`, `REORDER`, `DELAY`), `tsocheck.py` (does the card get frames to
  cut), `dhcptest.sh`, `cputest.py`, `racetest.sh` (k15's, for this machine).
  `test/`: `drv.s`, `unit.py`
  (`test_pair`: two processors at once), `tcpt.py` (model of `tcp`), `bench.py`
  (`make bench`: instructions per routine), `lpion.s` (for `lpicheck.py`: turns the ITS
  and LPIs on, as a Linux would, and jumps to the image), `www/`.

## Registers and memory (`src/os.s`)

- `x28` = this processor's 2 MiB BSS (`0x00..0xff` scalars, `0x100..0xfff` small scratch,
  `0x1000+` page-aligned buffers — every offset is a single instruction off `x28`)
- `x27` = `robase`, read-only constants, then at `DESC` the image's own part: the
  descriptor, the key, EECERT, `SITE` (all relocated to a 2 MiB boundary at boot)
- `x26` = shared cross-processor state (`TXLOCK`, `NCPUM`, `NCPUA`, `NCPU`, `RNGL`, `MYIP`,
  `DHA..DHX`): in the first processor's BSS
- `x25` = `FR`, this processor's Ethernet frame buffer (`P_ADV..P_EV`), or a frame where
  it lies in the processor's ring; its length is the dword in front of it (`P_LEN`: `RXLEN`)
- `x24` = current connection slot (`PSLOT = 24`, `TSLOT = 128`, `C_IP..C_RTO`)
- Default for calls: `x0-x17`, `x29`, `v0-v15`, flags are scratch; `x19-x23` are kept;
  **`v16-v31` hold the AES S-box for good** (`CRYPTO`: they hold nothing, and nobody uses
  them but `shablk`, for which `v16` is scratch; the hash routines clobber `v0-v5` then, not
  `v0-v3`); `sp` moves in steps of 4
  (`SCTLR_EL2.SA = 0`).
  Where a routine keeps its x86 interface: rdi→x0, rsi→x1, rcx→x2, rdx→x3, rax→x4,
  r8-r15→x8-x15, CF/ZF results → `cs`/`eq`.

## Hardware (BCM2711, and `PLAT=hz`)

- Runs in EL2 throughout, interrupts masked, polling only. A fault's vector is `_start`
  itself (`VBAR_EL2 + 0`, SP_EL0 selected), which resets when it finds the MMU on: the
  watchdog (`PM_BASE`; PSCI on `PLAT=virt`).
- A turn of `poll` with nothing to do ends in a `nap` (poll.s; not hz), 38 us at most. The
  Pi: `wfe`, ended by the counter's event stream (`CNTHCTL_EL2` = 0xa7 in `apstart`:
  EVNTEN, EVNTI = 10, every 2048 counts of 54 MHz). virt: QEMU has no event stream and its
  `wfe` goes on at once, so `wfi` until the EL2 timer's interrupt (`CNTHP`, 26), which is
  never taken (masked) but must reach the processor: `apstart` turns on the GICv2's
  distributor, that interrupt and the processor's interface (`GICD`, `GICC`). The timer
  is turned off after each nap, which takes its line down again.
- W^X via 2 MiB L2 blocks (`start.s`): move `.rodata` up to a 2 MiB boundary, zero
  everything in the first 2 MiB outside `.text`, then MMU + `SCTLR_EL2.WXN`. Blocks from
  BASE: code | data | four BSS (`x28`: one a processor) | the card's packet buffers (not
  cached) | page tables | table space up to `RAMSZ` (assumes gpu_mem ≤ 128 MiB). One set
  of page tables serves all processors.
- The other processors: woken by `cpus` once setup is done (PSCI CPU_ON, `smc`; `hvc` on
  `PLAT=hz`; on the Pi out of the firmware's stub at `SPIN` as soon as the data has moved,
  to wait for GO), each through `apstart` (its own vector, MMU, W^X; where its BSS is, it
  reads in the moved descriptor at x27: `BSSOFF`) to `apgo`: a number (`ldaxr`/`stlxr` on
  `NCPU`), a BSS that is a copy of the first's, its S-box, its ring and timer queue.
  Frames go to the largest power of two of them (`NCPUM`); one that gets none rests (`wfi`).
- Clock: `CNTPCT_EL0` / (`CNTFRQ_EL0 >> 11`) = 1/2048 s ticks.
- `MON=1` (`mon.s`): `count` (os.s) adds to four dwords of a processor's own (`MONC`: naps,
  handshakes, requests, frames lost); `mon`, in the first processor's idle turn, once a
  second, copies and sums them into `MONV` (x26, from `NCPUA` on: `MONW` dwords), and on a
  Pi takes the firmware's last answer and asks again (the property channel, as `nicinit`
  does for the MAC; the message at the card's block + 1 MiB). `respond` (seg.s) writes
  `MONV` in hex over the last 8 `MONW` bytes before port 80's answer's last byte: the
  image has a line of 128 zeros there (`MONPAD`; k15's `pack.py`, checked by `mkimage.py`).
- RNG: `RNG200` (`RNDR` on `PLAT=virt`), stuck-draw comparison against `RLAST`.
- Crypto (constant-time, no secret-dependent branch or memory index):
  - AES-128: the S-box is computed at boot (`sboxinit`) into `v16-v31`, looked up with `tbl`/`tbx`
  - GHASH: bits reversed in each byte (`rbit`), multiplied a byte at a time with the 8-bit `pmull`
  - SHA-256: scalar, `KT`/`HT` computed at boot (`shaconst`)
  - Curves: 4x64 limbs (`mul`/`umulh`/`adcs`), `vm` 2-byte programs, Edwards + P-256 comb
    tables built at boot (`ecinit`), 64-nonce pool per CPU (`stock`)
  - `CRYPTO` (not the Pi): `aese`/`aesmc`, the 64-bit `pmull`, `sha256h` instead of the first
    three. The round keys begin 16 bytes below a multiple of 256 then (`RK`, `HKS`: `aesr`
    counts on it); `gh1` has H in `v14` and, its halves the other way round, in `v5`; the
    SHA-256 state (SH, TSH, HT) is a to h in order, not in swapped pairs, and a block's 64
    words go to `WS`, behind `KT`
- NIC: BCM2711 `GENET` v5 (`0xfd580000`) + BCM54213PE RGMII PHY (MDIO address 1), software
  checksums, no TSO. `genet.s` follows U-Boot's `bcmgenet.c` (order of the register writes:
  `GTAB` in os.s; ring 16; 256 buffers of 2 KiB each way) and Linux for the clock delays
  ("rgmii-rxid": the PHY delays RXC, the MAC TXC); MAC address from the VideoCore mailbox;
  promiscuous (`tcp` looks at the addresses); full duplex assumed. It writes more than it
  may need to: trim only with a Pi at hand. A frame to send is built in the processor's own
  memory (`TXF`, x28 + 0x2000: cached, no lock), and `txgo` copies it into the card's block
  (not cached) with `TXLOCK` held for that alone; on virtio the lock is held from `txbuf`
  to `txgo`, and the frame is built in the card's. `txgo` finds the card's buffer from x26
  (8 MiB behind the first BSS: start.s), not from the descriptor.
- `PLAT=hz`: EL1 (no EL2), PSCI by `hvc`, `cntvct_el0`; all RAM cached (the cards are the
  host's processors); KVM's MMIO takes single `ldr`/`str` only (no pairs, writeback or
  SIMD); Linux's kexec leaves the cards (and bridges) without bus mastering, and the
  card's `device_feature_select` at 1, which its reset does not change (`vinit` writes 0
  before it reads what the card offers: without that, no TSO on the server, and all else
  the same); no RNDR. Entered by kexec, by QEMU's -kernel, or by UEFI firmware (`efi`): then
  BASE is where the firmware had RAMSZ to give, and the image begins at BASE itself, not
  512 KiB above it.
