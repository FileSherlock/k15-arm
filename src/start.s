// start.s: `_start`, `apstart` — where the image is entered, up to memory that is ours and the
// MMU: the read-only data moved out of the code's block, what a loader left zeroed, page
// tables that say who may do what, then `setup`; and where the other processors begin, up
// to the same MMU (port of ../k15/src/start.asm, and of os.asm's `tramp`). EL2 throughout,
// no interrupts. (`reset` and `apgo` are in poll.s: _start falls through to setup.s.)
//
// Memory, in blocks of 2 MiB from BASE, the 2 MiB boundary below the image (0 on a Pi,
// 0x40000000 on virt: a gigabyte's start, and the image is 0x80000 above it):
//   BASE           the code, zeros around it and nothing else    read-only, executed
//   BASE + 2 MiB   the read-only data (x27), one block or more   read-only
//   x28            the first processor's BSS (zeroed), and behind
//                  it one for each of the other MAXCPU - 1       written
//   + 8 MiB        the card's packet buffers (zeroed): x19       written, not cached
//   + 10 MiB       the page tables: its last two pages (zeroed)  written
//   + 12 MiB       the table space: x20, to BASE + RAMSZ: x21    written; NOT zeroed
// The rest of the first 4 GiB: blocks of 1 GiB, written; one of them is the devices'.
// Nothing but the first block is executed: all else is XN, and WXN bars what is written.
// One set of page tables serves every processor: what is a processor's own is its BSS,
// and that is wherever its x28 says.
.if MAXCPU != 4 || CPUBSS != 0x200000
  .error "start.s lays out four processors' BSS of 2 MiB each"
.endif
.equ GO, 2040                   // (a Pi) the qword of the card's block that tells the others to go on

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
// Gives `setup` (falling through to it by way of `shaconst`): x25-x28 and sp as os.s says,
// x19 = the card's block (2 MiB, zeroed, not cached), x20 = the table space, x21 = its end
// (2 MiB aligned; NOT zeroed: it is as the loader left it, and whoever uses a part zeroes
// it). Level 2 of the page tables is at x20 - 0x2000, level 1 at x20 - 0x1000. x1-x10 are
// scratch (x0: see `apstart`).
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
// apstart: where each of the other processors begins, in EL2 with the MMU off and x0 = 1
// (virt: PSCI's CPU_ON says so, `cpus`; a Pi: `apspin`, where the firmware's stub sends
// them: it has had them wait for an address at SPIN + 8 n), and where the first goes on,
// with x0 = its SCTLR_EL2, whose bit 0 is clear (the MMU is off), and which is left alone
// up to the MMU. What both need comes first; then another processor skips what the
// first makes, turns the MMU on over the same tables, and goes on to `apgo` (poll.s).
// (For it, too, a fault is the machine's end: VBAR_EL2 is `_start`, the MMU is on.)
apstart:
        msr daifset, #15                 // no interrupts
        msr spsel, #0
        adr x10, _start
        msr vbar_el2, x10
        mov x1, #0x33ff
        msr cptr_el2, x1                 // no trap for FP/SIMD
        // What ends a processor's `nap` (poll.s). A Pi: the event stream of the counter's
        // bit 10, which makes a `wfe` return 38 us later at most (54 MHz: every 2048 counts;
        // and bits 0 and 1, which keep the timers EL1's too, as if that mattered).
        // QEMU has no event stream, and its `wfe` does not wait: there it is the EL2
        // timer's interrupt (26: a level, which is up while the timer says so), which has
        // to get as far as the processor to end a `wfi`, masked as it is: the distributor
        // passes it on, this processor's interface lets every priority through.
.if VIRT
        mov x1, #GICD
        mov w2, #1
        str w2, [x1]                     // GICD_CTLR
        lsl w3, w2, #26
        str w3, [x1, #0x100]             // GICD_ISENABLER0 (each processor has its own)
        add x1, x1, #GICC - GICD
        str w2, [x1]                     // GICC_CTLR
        mov w3, #0xff
        str w3, [x1, #4]                 // GICC_PMR
.else
        mov x1, #0xa7                    // EVNTI = 10 | EVNTEN | EL1PCEN | EL1PCTEN
        msr cnthctl_el2, x1
.endif
        and x9, x10, #-0x200000          // x9 = BASE
        // The BSS: the first processor's is the next block behind the data (BSSOFF from
        // BASE), and the data's last qword is ROLAST from robase: the descriptor's first
        // qword (k15's tools/mkimage.py) has both. The first processor reads it in the image (x2:
        // where the data is), another where the first has moved it (x27): the image's is
        // zeros by then.
        add x27, x9, #0x200, lsl #12
        adr x2, robase
        tst x0, #1
        csel x8, x27, x2, ne
        ldr x3, [x8, #DESC - robase + D_ROLAST] // (w3 = ROLAST, and BSSOFF above it: a
        add x28, x9, x3, lsr #32         // qword, as the MMU being off asks)
        add x26, x28, #SHARED
        add x19, x28, #0x800, lsl #12    // (x28 to x20: 12 MiB, k15's mkimage.py: BSS_TO_TABLES)
        add x20, x19, #0x400, lsl #12
.if VIRT
        tbnz x0, #0, 9f                  // another processor: all is made
.else
        tbz x0, #0, 2f
        // Another processor (on a Pi 4 all three come; QEMU's raspi4b comes this far, and its
        // first processor never says go: it has no GENET): it waits here, out of the stub,
        // which is zeroed below, until the first has made everything it will read (`cpus`:
        // GO, in the card's block, which the first writes around its cache; we read around
        // ours, the MMU being off). The `isb` behind SCTLR_EL2 orders that look before all
        // we read then. Each time it wakes and may not go yet, it begins anew, as if the
        // stub had sent it again (that saves a branch: all of `apstart` can be done twice).
        wfe
        ldr x1, [x19, #GO]
        cbnz x1, 9f
apspin: mov x0, #1
        b apstart
        // The first: GO is zeroed before the others can look at it (memory is as the last
        // life left it); they leave the stub once the data has moved (below).
2:      str xzr, [x19, #GO]
.endif
        // The read-only data (x2 = where it is, w3 = its last qword's offset) goes to the
        // block behind the code's, from the top down (it can be long: the two can overlap).
        // Its qwords are whole ones: up to 7 bytes behind the image come along.
1:      ldr x4, [x2, w3, uxtw]
        str x4, [x27, w3, uxtw]
        subs w3, w3, #8
        b.hs 1b
.if !VIRT
        // The other three get out of the stub: the data, with the descriptor that says where
        // their BSS is, is where they will read it (the `dsb`: before they can see that they
        // may go), and the event that makes them look comes behind the addresses.
        dsb sy
        adr x8, apspin
        stp x8, x8, [x9, #SPIN + 8]
        str x8, [x9, #SPIN + 24]
        sev
.endif
        // Zeros from the table space down to BASE: every BSS, the card's and the page tables'
        // blocks, and in the first block everything that is not code: where the data was
        // (it begins at a qword: of the 4 bytes that can lie before it, objcopy made
        // zeros), and below the image what a loader left (a device tree, QEMU's or the
        // firmware's stub). The stub goes last: nobody tells us that the other cores have
        // left it, but that takes them a few instructions, and us 14 MiB of zeros.
        mov x8, x20
1:      cmp x8, x28
        csel x8, x27, x8, eq             // (not the data where it is now,
        cmp x8, x2
        csel x8, x10, x8, eq             // nor the code)
        str xzr, [x8, #-8]!
        cmp x8, x9
        b.hi 1b
        add sp, x28, #STACK_OFF
        add x25, x28, #FR_OFF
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
        // Level 1: x1 (level 2 is 0x1000 below: | 3 = a table). (x4 is what the loop made
        // last: x3 | the gigabyte behind ours, memory)
.if VIRT
        orr x5, x3, #8                   // 0: the devices (UART, virtio)
        sub x6, x1, #0xffd               // 1 GiB: ours
        stp x5, x6, [x1]
        orr x5, x4, #0x40000000          // 2 (x4) and 3 GiB: memory, where there is any
.else
        sub x5, x1, #0xffd               // 0: ours
        stp x5, x4, [x1]                 // 1 GiB (x4) and 2 GiB: memory, where there is any
        orr x4, x3, #0x80000000
        orr x5, x4, #0x40000000          // 3 GiB: the devices (GENET, the peripherals)
        orr x5, x5, #8
.endif
        stp x4, x5, [x1, #16]
        // The MMU, on every processor (another one comes here from `apstart`, with nothing
        // but x0, x19, x20 and x26-x28: the tables are in memory, written with the MMU off,
        // long before it was told to come).
9:      sub x1, x20, #1, lsl #12         // level 1
        msr ttbr0_el2, x1
        mov x2, #0x44ff                  // attributes: 0 = cached, 1 = not, 2 and up = a device's
        msr mair_el2, x2
        movz x2, #0x3520                 // 32 bits of address in pages of 4 KiB, the tables
        movk x2, #0x8080, lsl #16        // read through the cache
        msr tcr_el2, x2
        tlbi alle2                       // What we rely on: nothing has run with a cache on
        dsb sy                           // since the reset that emptied them (the firmware's
        isb                              // stub leaves SCTLR_EL2's M, C and I off), so no
        mov x2, #0x1835                  // line is older than what we wrote. The TLB we
        movk x2, #0x30cd, lsl #16        // empty. Then: M, C, I and WXN on; A and SA off
        msr sctlr_el2, x2                // (os.s: sp moves in steps of 4, unaligned reads)
        isb
        tbnz x0, #0, apgo                // another processor: on to its own memory (poll.s)
.ifdef DEBUG
        dbg '\n'
        b shaconst                       // (debug.s's code lies between)
.endif
        // falls through to setup.s, the first of .text: `shaconst`, then `setup`
