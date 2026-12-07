// debug.s: `dbg`, `dbgx`, `fault` — signs of life on the serial line (make DEBUG=1: os.s includes
// this file only then, and a build without DEBUG has nothing of it). The line is the PL011
// at UART: QEMU's `-serial stdio` on both machines; on a Pi 4, UART0 as the firmware leaves
// it (config.txt: enable_uart=1, and dtoverlay=disable-bt to have UART0 and not the mini
// UART on GPIO 14/15; 115200 8N1). It needs no setup, and can be used from the first
// instruction on: before the MMU is on every address is as it is, after it the devices'
// gigabyte is mapped (start.s). In the sources: between .ifdef DEBUG and .endif.
// A DEBUG build writes "k" when it is entered, a newline when `setup` begins, and for a
// fault "!" and what it was (`fault`), before the machine starts anew.

// dbg c: writes the character c, once the line has room for it. Clobbers x16, x17; the
// flags and everything else are left alone (no stack, no call).
.macro dbg c
        li x16, UART
.Ldbg\@: ldr w17, [x16, #0x18]           // (the flags register: bit 5 = the queue is full)
        tbnz w17, #5, .Ldbg\@
        mov w17, #\c
        str w17, [x16]
.endm

.section .text, "ax"

// fault: where `_start` sends a fault in a DEBUG build: "!" and the fault's ESR_EL2, ELR_EL2
// and FAR_EL2 (what it was, where, and at which address), then `reset`.
fault:  dbg '!'
.if HZ
        mrs x0, esr_el1                  // (hz: EL1)
        bl dbgx
        dbg ' '
        mrs x0, elr_el1
        bl dbgx
        dbg ' '
        mrs x0, far_el1
.else
        mrs x0, esr_el2
        bl dbgx
        dbg ' '
        mrs x0, elr_el2
        bl dbgx
        dbg ' '
        mrs x0, far_el2
.endif
        bl dbgx
        dbg '\n'
        b reset

// dbgx: writes x0 as 16 hex digits. Clobbers x14-x17 and the flags (x0 is left alone).
dbgx:   mov w14, #60
        li x16, UART
1:      lsr x15, x0, x14                 // the next digit, from the top
        and w15, w15, #15
        cmp w15, #10
        add w15, w15, #'0'
        add w17, w15, #'a' - '0' - 10
        csel w15, w15, w17, lo
2:      ldr w17, [x16, #0x18]
        tbnz w17, #5, 2b
        str w15, [x16]
        subs w14, w14, #4
        b.pl 1b
        ret
