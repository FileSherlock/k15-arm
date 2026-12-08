// hzstart.s: `_start` for PLAT=hz (os.s takes it instead of start.s): a Hetzner Cloud ARM64
// server, which is QEMU's virt machine under KVM, entered at EL1 (kexec from the Linux it
// runs: tools/hz.sh; or QEMU's -kernel: tools/run-hz.sh). What start.s does at EL2, done at
// EL1, behind the header of an arm64 Linux Image, with these differences:
//   - every block of RAM is cached, the card's too: the cards are the host's processors,
//     which write into it through their caches (a mapping that is not cached would read
//     around what they wrote);
//   - the caches are cleaned first, BASE up to the table space: the kernel before us had
//     them on, and lines it left about memory we write with the MMU off would be read
//     instead of what we wrote once they are on, or written back over it;
//   - 40 bits of address (the PCIe configuration space at 0x40_1000_0000, the cards'
//     registers from 0x80_0000_0000), in the last five pages of the page tables' block:
//     level 0 (two entries), level 1 (two pages: 1 TiB of gigabytes, each a device's but
//     the two that level 2 has), level 2 (two pages: BASE's gigabyte and the next, of which
//     BASE up to BASE + RAMSZ is mapped as start.s maps it, and nothing else).
// BASE is the 2 MiB boundary below the image, wherever the loader put it (kexec: the lowest
// one in RAM that has RAMSZ behind it; -kernel: 0x40000000).

// _start: the image's first instruction, and the vector of every fault (VBAR_EL1 + 0: SP_EL0
// selected), as in start.s. Its first two words are the Image header's code0 and code1
// (Documentation/arch/arm64/booting.rst), and the rest of the header lies behind them: data
// in .text, for the loader (hz only).
// Takes nothing (x0, the device tree's address, is not used). Gives `setup` what start.s
// gives it; the other processors begin at `apstart`.
.globl _start
_start: mrs x0, sctlr_el1                // code0
        b 1f                             // code1
        .quad 0x80000                    // text_offset: 512 KiB above a 2 MiB boundary
        .quad RAMSZ - 0x80000            // image_size: all that is ours (kexec: what it adds behind)
        .quad 2                          // flags: little-endian, pages of 4 KiB
        .quad 0, 0, 0
        .ascii "ARM\x64"                 // magic
        .long 0
1:
.ifdef DEBUG
        tbnz x0, #0, fault               // (which says what it was, and goes on to `reset`)
        dbg 'k'
.else
        tbnz x0, #0, reset               // a fault: the MMU is on
.endif
// apstart: where each of the other processors begins, in EL1 with the MMU off and x0 = 1
// (PSCI's CPU_ON says so: `cpus`), and where the first goes on, with x0 = its SCTLR_EL1,
// whose bit 0 is clear, and which is left alone up to the MMU (as start.s).
apstart:
        msr daifset, #15                 // no interrupts
        msr spsel, #0
        adr x10, _start
        msr vbar_el1, x10
        mov x1, #0x300000
        msr cpacr_el1, x1                // FPEN: no trap for FP/SIMD
        and x9, x10, #-0x200000          // x9 = BASE
        add x27, x9, #0x200, lsl #12
        movz x28, #:abs_g1:bssoff
        add x28, x28, x9                 // (the first processor's BSS)
        add x26, x28, #SHARED
        add x19, x28, #0x800, lsl #12
        add x20, x19, #0x400, lsl #12
        tbnz x0, #0, 9f                  // another processor: all is made
        mov x8, x9                       // The caches, BASE up to the table space: cleaned and
2:      dc civac, x8                     // invalidated a line (64 bytes: Neoverse N1's) at a
        add x8, x8, #64                  // time, before anything is written there (on every
        cmp x8, x20                      // processor: these go to all of them)
        b.lo 2b
        dsb sy
        // The read-only data to the block behind the code's (as start.s).
        adr x2, robase
        movz x3, #:abs_g1:rolast
        movk x3, #:abs_g0_nc:rolast
1:      ldr x4, [x2, x3]
        str x4, [x27, x3]
        subs x3, x3, #8
        b.hs 1b
        // Zeros from the table space down to BASE, but the data and the code (as start.s).
        mov x8, x20
1:      cmp x8, x28
        csel x8, x27, x8, eq
        cmp x8, x2
        csel x8, x10, x8, eq
        str xzr, [x8, #-8]!
        cmp x8, x9
        b.hi 1b
        add sp, x28, #STACK_OFF
        add x25, x28, #FR_OFF
        mov x21, #RAMSZ
        add x21, x21, x9
        // The page tables. An entry: 0x701 = a block, accessed, shareable, written; bits 53
        // and 54 = never executed; + 0x80 = read-only; 0x405 = a device's block, written (and
        // so never executed: WXN); + 3 = a table.
        sub x1, x20, #5, lsl #12         // level 0
        add x2, x1, #1, lsl #12          // level 1
        orr x3, x2, #3
        add x4, x3, #1, lsl #12
        stp x3, x4, [x1]                 // level 0's two entries: level 1's two pages
        lsr x7, x9, #30
        add x7, x2, x7, lsl #3           // (BASE's gigabyte's entry)
        mov x3, #0x405
        mov x4, #0x40000000
3:      str x3, [x2], #8                 // level 1: 1 TiB, every gigabyte a device's,
        add x3, x3, x4
        tbz x3, #40, 3b
        orr x4, x2, #3                   // but BASE's and the next: level 2's two pages
        add x5, x4, #1, lsl #12
        stp x4, x5, [x7]
        ubfx x7, x9, #21, #9
        add x7, x2, x7, lsl #3           // level 2, from BASE's block on:
        mov x3, #0x701
        movk x3, #0x60, lsl #48
        orr x6, x3, #0x80
        add x4, x9, #0x781               // the first: the code: read-only, executed
4:      str x4, [x7], #8
        add x9, x9, #0x200, lsl #12      // the next:
        cmp x9, x28
        csel x4, x6, x3, lo              // below the BSS: the data: read-only
        orr x4, x4, x9
        cmp x9, x21
        b.lo 4b
        // The MMU, on every processor (another one comes here from `apstart`: as start.s).
9:      sub x1, x20, #5, lsl #12         // level 0
        msr ttbr0_el1, x1
        mov x2, #0x4ff                   // attributes: 0 = cached, 1 = a device's (nGnRE)
        msr mair_el1, x2
        movz x2, #0x3518                 // 40 bits of address in pages of 4 KiB, the tables read
        movk x2, #0x8080, lsl #16        // through the cache; no walks from TTBR1_EL1
        movk x2, #2, lsl #32             // (EPD1); physical addresses of 40 bits
        msr tcr_el1, x2
        tlbi vmalle1                     // (nothing of the kernel before us in the TLB, nor
        ic iallu                         // in the instruction cache)
        dsb sy
        isb
        mov x2, #0x1835                  // M, C, I and WXN on; A and SA off (as start.s)
        movk x2, #0x30cd, lsl #16
        msr sctlr_el1, x2
        isb
        tbnz x0, #0, apgo                // another processor: on to its own memory (poll.s)
.ifdef DEBUG
        dbg '\n'
        b shaconst                       // (debug.s's code lies between)
.endif
        // falls through to setup.s, the first of .text: `shaconst`, then `setup`
