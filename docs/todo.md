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
- The Pi 4 next to nginx (2026-12-19): done, 6,400 new TLS 1.3 connections a second against
  1,550 (docs/status.md). Left:
  - k15-studio writes `arm_boost=1` and `force_turbo=1` into a Pi card's config.txt (without
    them the clock falls to about a third a minute after the start), and ships the four
    rpi4 systems made anew (`make systems`).
  - The heat at full clock: 69 C after a minute of handshakes on all four cores, in the open,
    no heat sink, and still rising. A longer run, to see whether the firmware throttles
    (80 C); `mon.py` shows it.
  - Where a handshake's time goes now (`make bench`), if more is wanted.
- EEE, left: one run of k15 with the PC's own EEE on again (it was off for the runs after
  the fix), and the four rpi4 systems made anew with the fix (`make systems`).
- The Pi 5 (a real port):
  - Cortex-A76 has AES, PMULL and SHA2: the `CRYPTO` path of `PLAT=hz` applies.
  - A 3-pin UART connector of its own: the Debug Probe's JST cable fits it.
  - Ethernet is on the RP1, over PCIe: a Cadence GEM, a new driver and PCIe setup.
  - Other addresses; the firmware in the EEPROM (no `start4.elf`), a Pi 5 device tree.
  - The random number generator: is it the Pi 4's? To be checked.
  - The netboot rig and the serial-first, a-mark-a-step way carry over.
