# k15-arm: build, run, test

- `make` → `build-virt/kernel8.img` for QEMU (`PLAT=virt`, default); `make PLAT=hz` →
  `build-hz/kernel8.img`; `make PLAT=rpi4` → `build/kernel8.img` for the Pi 4. Two steps:
  the **system** (`$(B)/system.bin`, `make system`: `src/os.s` assembled with the curves'
  public constants, `tools/ecgen.py` from `../k15/tools/ec.py`; the same bytes for every
  site, certificate, key and address; no secret in it), then the **image**
  (k15's `tools/mkimage.py`: the system, and behind it the descriptor, the key, EECERT and the
  site, from what `../k15/tools/gen.py` and `pack.py` wrote into `$(B)/k15`). `cert/` and
  `build*/` hold the private key and stay out of git. `make systems`: every variant of hz
  and rpi4 into `systems/` with `SHA256SUMS`, what k15-studio ships;
  `../k15/tools/mkimage.py verify SYSTEM IMAGE` checks an image against its system byte for byte,
  and (its `check`) that every number of the image's that the code reads through leads inside
  the part it is meant for: a new one gets a check there and a case in k15's `tools/verifytest.py`
  (`make test` runs it). The same files do it for k15.
  Options: `IP` (none: it asks by DHCP), `IP6`, `NAME`, `SAN`, `SITE`, `P80`, `HSTS`, `CACHE`,
  `HEADERS`, `COMPRESS` (the image's), `FIXIP=1`/`V6=1` (the variant without the addresses,
  for `make system`), `MON=1` (the variant that shows the machine's numbers on port 80, and
  with it `P80=redirect`; `python3 tools/mon.py HOST[:PORT] [SECONDS]` reads them: the Pi's
  temperature and throttling, how busy each processor is, handshakes and requests a second), `CRYPTO` (Makefile), `CAP`, `TSHARE`, `IDLE`, `NOTSO`, `BIGSH`, `KEYLIFE`,
  `WIN`, `DHMAX`, `NAPQ` (`NAPQ=0`: no processor ever rests, to measure against; poll.s) (os.s; a build directory's system is made anew when one of them, the
  variant, `PLAT` or `TEST` changes), `DEBUG=1`
  (`src/debug.s`: `dbg`, `dbgx` on the PL011; a fault prints `!ESR ELR FAR`).
- **Nothing of a site, certificate, key or address may be assembled into the system.** What
  differs between images is read at run time from the descriptor (`os.s`: `D_...`, the
  same layout in k15's `tools/mkimage.py`; `DVER` changes when it does): `ldr wN, [x27, #DESC -
  robase + D_...]`. A number that would cost a division or a test at run time is worked
  out once by `mkimage.py` and is a field of its own (`OBMAX_DIV_P80`, `P80_ROOM`, `IP6S`,
  `HS_SHIFT`, `ROLAST`, `BSSOFF`); a bound the code relies on is checked there and pinned
  in `os.s` (`CHMAX`, `OBMAX`, the transcript). The system's last 16 bytes (`SYSID`) say
  which variant it is. test/unit.py takes `SITE`, `EECERT`, `IP6` and the site's numbers
  from the image's descriptor (`mkimage.descriptor`).
- `tools/run.sh` boots the virt image (`-M virt,virtualization=on -cpu max`: EL2, and
  RNDR as the generator) with ports 443/80 at 127.0.0.1:8443/8080; `python3 tools/smoke.py`
  checks it end to end. k15's test site: `python3 -B ../k15/tools/mksite.py build-virt/www 1
  && SITE=build-virt/www tools/run.sh`. Its header says how to put the image on an SD card.
- `make test` builds `build-test` (`TEST=1`: `test/drv.s` stands at `_start` and runs
  routines one by one from call records) and runs `test/unit.py` on QEMU; then the same in
  `build-testx` (DHCP and IPv6) and, for the groups TSO changes, `build-testn`, `-testnx`
  (`NOTSO=1`: what the Pi's image has); then `build-testc` (`CRYPTO=1`: everything) and
  `-testcx` (the groups that reach AES or SHA-256), and `build-testg`, `-testgx`
  (`PLAT=rpi4`: the group `genet` alone; `make test ARGS=genet` builds and runs only these
  two).
  80 seconds.
- `EFI=1 tools/run-hz.sh`: the hz image started by UEFI firmware (AAVMF) from the disk
  `tools/efidisk.py` makes of it (`$B/disk.img`); `python3 tools/lpicheck.py`: that the
  image leaves the GIC's ITS and LPIs off (four QEMU runs, 15 s). `tools/run.sh` and
  `run-hz.sh` take `CRYPTO` from the environment.
- `unshare -Urn tools/tap.sh python3 tools/tsocheck.py` (`B=`: a virt or hz image whose
  site has a large file, k15's `mksite.py`): the frames as the card gets them, uncut;
  `... tsocheck.py none` for an image built with `NOTSO=1`.
- `unshare -Urn tools/dhcptest.sh` (`B=`: an image built without `IP=`): the DHCP client
  over tap against k15's `dhcptest.py`, a server that does right and wrong; `... real`:
  against dnsmasq, with a renewal.
