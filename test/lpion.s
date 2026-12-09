// lpion.s: what a Linux leaves of the interrupt controller when it starts the PLAT=hz image
// by kexec, for tools/lpicheck.py: QEMU's virt machine (gic-version=3) begins here, at
// LPION, in EL1 with the MMU off. The GIC's ITS and LPIs are turned on the way Linux turns
// them on, with every table in RAM that is the image's afterwards: each redistributor's
// property and pending table (GICR_PROPBASER, GICR_PENDBASER; GICR_CTLR.EnableLPIs), the
// ITS's device and collection table and its queue of commands (GITS_BASER0, GITS_BASER1,
// GITS_CBASER; GITS_CTLR.Enabled). Then on to the image at IMAGE (the check loads it there:
// 32 MiB into RAM, whose start QEMU keeps for its device tree when it is given no kernel);
// without one (its first word is 0) the machine stays here, as Linux left it. Not a part
// of any image: assembled by the check alone.
.equ GICD,  0x08000000          // the distributor; the ITS 0x80000 above it, the redistributors behind that
.equ TABLE, 0x50000000          // the tables: 64 KiB each, zeros
.equ IMAGE, 0x42080000
.equ LPION, 0x80000000          // where the check loads this (behind all that is the image's)

        mov x1, #GICD + 0x80000          // the ITS
        mov x2, x1
        mov x3, #TABLE
        mov w4, #1
1:      add x2, x2, #0x20, lsl #12       // each redistributor:
        add x5, x3, #13                  // LPIs of 14 bits
        str x5, [x2, #0x70]              // GICR_PROPBASER
        add x3, x3, #0x10, lsl #12
        str x3, [x2, #0x78]              // GICR_PENDBASER: a table of its own
        str w4, [x2]                     // GICR_CTLR: EnableLPIs
        ldr w5, [x2, #8]                 // GICR_TYPER
        tbz w5, #4, 1b                   // until the last
        add x3, x3, #0x10, lsl #12
        orr x5, x3, #1 << 63             // valid
        str x5, [x1, #0x100]             // GITS_BASER0: the device table
        add x5, x5, #0x10, lsl #12
        str x5, [x1, #0x108]             // GITS_BASER1: the collection table
        add x5, x5, #0x10, lsl #12
        str x5, [x1, #0x80]              // GITS_CBASER: a page of commands,
        str xzr, [x1, #0x88]             // GITS_CWRITER: none of them yet
        str w4, [x1]                     // GITS_CTLR: Enabled
        mov x6, #IMAGE
        ldr w5, [x6]
2:      cbz w5, 2b                       // no image
        br x6
