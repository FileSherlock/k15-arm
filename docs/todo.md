## k15-arm
- A `make` target for a debug image for the netboot rig (`DEBUG=1`, `dtoverlay=disable-bt`).
- The Pi 4, not yet seen: IPv6, the watchdog reset, a DHCP renewal, a day's uptime, the rates.
- The Pi 4 by DHCP went silent (2026-12-18, rpi4-dhcp from k15-arm 0e0651a, a card written
  by the studio): found at 192.168.1.115 at 19:32, and from about 19:48 no answer to TCP 80,
  443 or ping, while ARP still was (the neighbour REACHABLE). About half of a 30-minute
  lease: the renewal? To be looked at on the rig, with the serial console.
- The Pi 4 at full power: an idle turn of `poll` ends in a `nap` now (2026-12-18: `wfe`,
  ended by the counter's event stream, `CNTHCTL_EL2`, every 38 µs; docs/status.md has what
  QEMU shows of it). Seen on the rig: it idles at 39 C, at 50 C without (`NAPQ=0`).
  Left: a USB power meter, with and without.
  If that is not enough: the GENET's interrupt through the GIC-400 and `wfi` (no wakes
  at all with nobody asking), or the firmware lowers the ARM clock (`arm_freq` in
  config.txt, or the mailbox's set clock rate).
- Monitoring (`make MON=1`, `tools/mon.py`; 2026-12-18): to be seen on the rig (the
  firmware's temperature and throttling). In k15-studio: port `MON` in pack.py and the
  `-mon` variant in mkimage.py to Go (`release.sh` stops at them), a tick for it when a Pi's
  card is written, and Your sites shows what mon.py prints. Not for hz yet (no nap there,
  so no load; the rest would work).
- The Pi 4 next to nginx: match or beat it in new TLS 1.3 connections a second (2026-12-19:
  725 against nginx's 1,520 to 1,550 with 64 and 512 at a time, on the same Pi; the table is
  in docs/status.md, "Next to Raspberry Pi OS and nginx"). Everything else there k15 has.
  - First, where a handshake's 5.5 ms of processor go: `make bench` (instructions per
    routine) for X25519, the P-256 signature and its preparation (`stock`), SHA-256, AES-GCM.
    OpenSSL does one on a Cortex-A72 in about 2.6 ms, the kernel and nginx included.
  - The clock: Linux runs at 1.8 GHz (`arm_boost=1` in config.txt), k15 at what the firmware
    leaves without it. To be read on the rig (the mailbox's get clock rate) and tried with
    `arm_boost=1`: up to a fifth, for no bytes.
  - Then the arithmetic, where bytes buy the most cycles, and what that costs in bytes: the
    rule is as few bytes as possible, so how many are worth it is the user's to say.
  - Measure as the table was: the SD card has Raspberry Pi OS with nginx set up (without
    the card the Pi netboots k15), `bench.c`, 15 s a row, EEE off on the Linux side.
- EEE, left: one run of k15 with the PC's own EEE on again (it was off for the runs after
  the fix), and the four rpi4 systems made anew with the fix (`make systems`).
- The Pi 5 (a real port):
  - Cortex-A76 has AES, PMULL and SHA2: the `CRYPTO` path of `PLAT=hz` applies.
  - A 3-pin UART connector of its own: the Debug Probe's JST cable fits it.
  - Ethernet is on the RP1, over PCIe: a Cadence GEM, a new driver and PCIe setup.
  - Other addresses; the firmware in the EEPROM (no `start4.elf`), a Pi 5 device tree.
  - The random number generator: is it the Pi 4's? To be checked.
  - The netboot rig and the serial-first, a-mark-a-step way carry over.
