// plat.inc: hardware addresses for QEMU virt (VIRT=1; and HZ=1 on an ARM64 server: the same
// machine under KVM, its cards on PCIe) vs BCM2711 (Pi 4, VIRT=0), and macros.

.if VIRT
  .equ UART,    0x09000000          // PL011
  .equ VIRTIO,  0x0a000000          // virtio-mmio slots (0x200 each)
  .equ ECAM,    0x4010000000        // PCIe configuration: bus << 20 | device << 15 | function << 12
  .equ GICD,    0x08000000          // GICv2: the distributor (GICD_CTLR; ISENABLER0 = 0x100),
  .equ GICC,    0x08010000          // a processor's interface (GICC_CTLR, PMR = 4): `nap`'s timer
.else
.if TEST                            // (make test, the Pi's image: QEMU's virt has none of these
  .equ DEVS,    0xa0000000          // devices. There each is so much lower: RAM that nothing else
.else                               // uses, and test/unit.py reads and writes it as the device
  .equ DEVS,    0                   // would: test_genet.)
.endif
  .equ MBOX,    0xfe00b880 - DEVS   // VideoCore mailbox 0
  .equ PM_BASE, 0xfe100000 - DEVS   // watchdog / power management (PM_RSTC=0x1c, PM_WDOG=0x24)
  .equ RNG200,  0xfe104000 - DEVS   // iproc-rng200 hardware RNG
  .equ UART,    0xfe201000 - DEVS   // PL011 (UART0)
  .equ GENET,   0xfd580000 - DEVS   // BCM2711 GENET v5 Gigabit Ethernet MAC
  .equ SPIN,    0xd8                // firmware stub: core n spins on [SPIN + 8*n]
  .equ PM_RSTC, 0x1c                // (off PM_BASE) reset control
  .equ PM_WDOG, 0x24                // (off PM_BASE) watchdog: ticks of 1/65536 s
  .equ PM_PASS, 0x5a000000          // what a write to either must carry
.endif
// RAM that is ours: from BASE (the 2 MiB boundary below the image: 0 on the Pi, 0x40000000
// on virt) to BASE + RAMSZ. The first version: fixed (a Pi 4 whose gpu_mem is no more than
// 128 MiB; QEMU with -m 1024). It ends within BASE's gigabyte (start.s: one level 2 table).
.equ RAMSZ,     0x38000000

// Load a 32-bit constant without literal pools (.text holds instructions only).
.macro li r, v
  .if ((\v) & 0xffff) == 0
    movz \r, #((\v) >> 16) & 0xffff, lsl #16
  .elseif ((\v) >> 16) == 0
    movz \r, #(\v)
  .else
    movz \r, #(\v) & 0xffff
    movk \r, #((\v) >> 16) & 0xffff, lsl #16
  .endif
.endm
