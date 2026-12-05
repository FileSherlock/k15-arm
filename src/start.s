// start.s: `_start`, `reset` — where the image is entered, up to memory that is ours and the
// MMU: the other cores parked, the read-only data moved out of the code's block, what a
// loader left zeroed, page tables that say who may do what, then `setup` (port of
// ../k15/src/start.asm). The first version: one processor, EL2 throughout, no interrupts.
//
// Memory, in blocks of 2 MiB from BASE, the 2 MiB boundary below the image (0 on a Pi,
// 0x40000000 on virt: a gigabyte's start, and the image is 0x80000 above it):
//   BASE           the code, zeros around it and nothing else    read-only, executed
//   BASE + 2 MiB   the read-only data (x27), one block or more   read-only
//   x28            this processor's BSS (zeroed)                 written
//   x28 + 2 MiB    the card's packet buffers (zeroed): x19       written, not cached
//   x28 + 4 MiB    the page tables: its last two pages (zeroed)  written
//   x28 + 6 MiB    the table space: x20, to BASE + RAMSZ: x21    written; NOT zeroed
// The rest of the first 4 GiB: blocks of 1 GiB, written; one of them is the devices'.
// Nothing but the first block is executed: all else is XN, and WXN bars what is written.

// _start: the image's first instruction. The firmware enters here (a Pi's at 0x80000,
// QEMU's -kernel at 0x40080000: the code runs wherever it is) in EL2 with the MMU off;
// and so does every fault later, which is the machine's end: `_start` is the vector too.
// The only exception there can be is a synchronous one from EL2 itself (interrupts are
// masked, nothing runs below EL2), and with the stack pointer of EL0 selected its vector
// is the first, at VBAR_EL2 + 0: here. So there is no table of vectors, and no padding up
// to the one at 0x200 that SP_EL2 would use. The two ways in differ by the MMU (a fault
// before it is on would start us anew: nothing can fault there).
// Takes nothing (what the firmware has in the registers is not used). Until the MMU is
// on, memory is read and written in aligned qwords only.
// Gives `setup` (by a jump): x25-x28 and sp as os.s says, x19 = the card's block (2 MiB,
// zeroed, not cached), x20 = the table space, x21 = its end (2 MiB aligned; NOT zeroed:
// it is as the loader left it, and whoever uses a part zeroes it). Level 2 of the page
// tables is at x20 - 0x2000, level 1 at x20 - 0x1000. x0-x10 are scratch.
.globl _start
_start:
.if TEST
    .include "drv.s"                     // (make test: test/drv.s runs routines one by one)
.endif
        mrs x0, sctlr_el2
.ifdef DEBUG
        tbnz x0, #0, fault               // (which says what it was, and goes on to `reset`)
        dbg 'k'
.else
        tbnz x0, #0, reset               // a fault: the MMU is on
.endif
        msr daifset, #15                 // no interrupts
        msr spsel, #0
        adr x10, _start
        msr vbar_el2, x10
        mov x0, #0x33ff
        msr cptr_el2, x0                 // no trap for FP/SIMD
        and x9, x10, #-0x200000          // x9 = BASE
.if !VIRT
        // The other three cores wait in the firmware's stub, each for an address at
        // SPIN + 8 n (BASE is 0 on a Pi): they get `park`, and the event that makes them
        // look once the data has moved (the addresses are long in memory by then).
        adr x0, park
        stp x0, x0, [x9, #SPIN + 8]
        str x0, [x9, #SPIN + 24]
.endif
        // The read-only data (x2 = where it is, x3 = its last qword's offset: link.ld's
        // `rolast`) goes to the block behind the code's, from the top down (it can be long:
        // the two can overlap). Its qwords are whole ones: up to 7 bytes behind the image
        // come along. The BSS: the next block behind it (link.ld's `bssoff` from BASE: a
        // multiple of 2 MiB below 4 GiB, so one `movz`).
        adr x2, robase
        movz x3, #:abs_g1:rolast
        movk x3, #:abs_g0_nc:rolast
        add x27, x9, #0x200, lsl #12
        movz x28, #:abs_g1:bssoff
        add x28, x28, x9
1:      ldr x4, [x2, x3]
        str x4, [x27, x3]
        subs x3, x3, #8
        b.hs 1b
.if !VIRT
        sev
.endif
        // Zeros from the table space down to BASE: the BSS, the card's and the page tables'
        // blocks, and in the first block everything that is not code: where the data was
        // (it begins at a qword: of the 4 bytes that can lie before it, objcopy made
        // zeros), and below the image what a loader left (a device tree, QEMU's or the
        // firmware's stub). The stub goes last: nobody tells us that the other cores have
        // left it, but that takes them a few instructions, and us 8 MiB of zeros.
        add x20, x28, #0x600, lsl #12
        mov x0, x20
1:      cmp x0, x28
        csel x0, x27, x0, eq             // (not the data where it is now,
        cmp x0, x2
        csel x0, x10, x0, eq             // nor the code)
        str xzr, [x0, #-8]!
        cmp x0, x9
        b.hi 1b
        add sp, x28, #STACK_OFF
        add x25, x28, #FR_OFF
        add x26, x28, #SHARED
        add x19, x28, #0x200, lsl #12
        orr x21, x9, #RAMSZ              // (BASE is a gigabyte's start: + is |)
        // The page tables, for 4 GiB as they are, in the last two pages of their block:
        // level 2 (our gigabyte in blocks of 2 MiB), and behind it level 1's four entries.
        // An entry: 0x741 = a block, accessed, shareable, written; bit 54 = never executed;
        // + 0x80 = read-only; + 4 = memory that is not cached; + 8 = a device's.
        sub x1, x20, #2, lsl #12
        mov x3, #0x741
        movk x3, #0x40, lsl #48
        orr x6, x3, #0x80
        orr x7, x3, #4
        add x4, x9, #0x7c1               // the first block: the code: read-only, executed
1:      str x4, [x1], #8
        add x9, x9, #0x200, lsl #12      // the next block:
        cmp x9, x28
        csel x4, x6, x3, lo              // below the BSS: the data: read-only
        cmp x9, x19
        csel x4, x7, x4, eq              // the card's: not cached (it writes there itself)
        orr x4, x4, x9                   // (behind x21, to the gigabyte's end: memory that
        tst x9, #0x3fffffff              // is not ours, mapped like the gigabytes below)
        b.ne 1b
        msr ttbr0_el2, x1                // level 1 (level 2 is 0x1000 below: | 3 = a table)
.if VIRT
        orr x4, x3, #8                   // 0: the devices (UART, virtio)
        sub x5, x1, #0xffd               // 1 GiB: ours
        stp x4, x5, [x1]
        orr x4, x3, #0x80000000          // 2 and 3 GiB: memory, where there is any
        orr x5, x3, #0xc0000000
.else
        sub x4, x1, #0xffd               // 0: ours
        orr x5, x3, #0x40000000          // 1 and 2 GiB: memory, where there is any
        stp x4, x5, [x1]
        orr x4, x3, #0x80000000
        orr x5, x4, #0x40000000          // 3 GiB: the devices (GENET, the peripherals)
        orr x5, x5, #8
.endif
        stp x4, x5, [x1, #16]
        mov x0, #0x44ff                  // attributes: 0 = cached, 1 = not, 2 and up = a device's
        msr mair_el2, x0
        movz x0, #0x3520                 // 32 bits of address in pages of 4 KiB, the tables
        movk x0, #0x8080, lsl #16        // read through the cache
        msr tcr_el2, x0
        tlbi alle2                       // What we rely on: nothing has run with a cache on
        dsb sy                           // since the reset that emptied them (the firmware's
        isb                              // stub leaves SCTLR_EL2's M, C and I off), so no
        mov x0, #0x1835                  // line is older than what we wrote. The TLB we
        movk x0, #0x30cd, lsl #16        // empty. Then: M, C, I and WXN on; A and SA off
        msr sctlr_el2, x0                // (os.s: sp moves in steps of 4, unaligned reads)
        isb
.ifdef DEBUG
        dbg '\n'
.endif
        b setup

// reset: the machine's end, from any state (MMU on or off; a fault's way here is `_start`):
// it starts anew. A Pi: the watchdog, set to 10 ticks (150 us), and a full reset when it
// runs out. virt: PSCI's SYSTEM_RESET. Never returns. On a Pi it ends in `park`, where the
// other cores are from the start: waiting for nothing, for ever.
reset:
.if VIRT
        movz w0, #0x0009
        movk w0, #0x8400, lsl #16
        smc #0
        b .
.else
        li x0, PM_BASE
        li w1, PM_PASS|10
        str w1, [x0, #PM_WDOG]
        add w1, w1, #0x20 - 10           // PM_PASS | 0x20: a full reset
        str w1, [x0, #PM_RSTC]
park:   wfe
        b park
.endif
