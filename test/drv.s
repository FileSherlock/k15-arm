// drv.s: the unit tests' driver (make test; QEMU virt at EL2, semihosting). It stands where
// `_start` is, sets the fixed registers up as boot would, and runs a list of calls that
// test/unit.py loaded at 0x42000000. Not part of the image.
//
// A call is 17 qwords: the routine's address, x0-x7, x19-x24, then an address and a length:
// those bytes are written out after the call, behind what it left in x0 and the flags.
// The list ends with an address of 0.
        mov x0, #0x33ff
        msr cptr_el2, x0                 // no trap for FP/SIMD
        adr x0, tvec
        msr vbar_el2, x0
        movz x1, #0x4010, lsl #16        // the first 4 GiB as they are, in four blocks: ordinary
        mov x0, #0x701                   // memory (with the MMU off, memory counts as a device's,
        mov x2, #1 << 30                 // and QEMU faults what is not aligned there)
1:      str x0, [x1], #8
        add x0, x0, x2
        tbz x0, #32, 1b
        sub x1, x1, #32
        msr ttbr0_el2, x1
        mov x0, #0xff
        msr mair_el2, x0
        movz x0, #0x3520
        movk x0, #0x8080, lsl #16
        msr tcr_el2, x0
        isb
        mov x0, #0x1835                  // MMU and caches on, no alignment checks (SA = 0)
        movk x0, #0x30c5, lsl #16
        msr sctlr_el2, x0
        isb
        movz x28, #0x4100, lsl #16
        add sp, x28, #STACK_OFF
        adrp x27, robase
        add x27, x27, #:lo12:robase
        add x25, x28, #FR_OFF
        movz x26, #0x4120, lsl #16
        mov w0, #1                       // (one processor takes frames, as `cpus` counts when
        str w0, [x26, #NCPUA]            // there is one; a test of more says so: NCPUM | NCPUA)
.ifndef OURIP
        li w0, 0x0f02000a                // (an image that asks for its address: it has been
        str w0, [x26, #MYIP]             // given 10.0.2.15, as the tests expect)
.endif
        bl shaconst
.ifndef CRYPTO
        bl sboxinit
.endif
        bl ecinit
        movz x19, #0x4200, lsl #16
        movz x20, #0x4300, lsl #16
1:      ldr x9, [x19], #8
        cbz x9, 3f
        stp x19, x20, [sp, #-16]!
        mov x10, x19
        ldp x0, x1, [x10], #16
        ldp x2, x3, [x10], #16
        ldp x4, x5, [x10], #16
        ldp x6, x7, [x10], #16
        ldp x19, x20, [x10], #16
        ldp x21, x22, [x10], #16
        ldp x23, x24, [x10], #16
        blr x9
        mrs x9, nzcv
        ldp x19, x20, [sp], #16
        stp x0, x9, [x20], #16
        add x19, x19, #14 * 8
        ldp x1, x2, [x19], #16
        mov x0, x20
        bl copy
        mov x20, x0
        b 1b
3:      mov x21, #0                      // exit code
texit:  movz x19, #0x4300, lsl #16
        sub x20, x20, x19                // output length
        sub sp, sp, #64
        adr x0, tname
        mov x1, #4                       // "w"
        mov x2, #7
        stp x0, x1, [sp]
        str x2, [sp, #16]
        mov x0, #1                       // SYS_OPEN
        mov x1, sp
        hlt #0xf000
        stp x0, x19, [sp]
        str x20, [sp, #16]
        mov x0, #5                       // SYS_WRITE
        mov x1, sp
        hlt #0xf000
        movz x0, #0x0026
        movk x0, #0x0002, lsl #16        // ADP_Stopped_ApplicationExit
        stp x0, x21, [sp]
        mov x0, #0x18                    // SYS_EXIT
        mov x1, sp
        hlt #0xf000
        b .
tnop:   ret
// For test_setup. tpart: the part of `setup` at x7 (in a test build each ends with `ret x23`).
// tfill: x2 into every qword from x0 up to x1. tdiff: x0 = how many of the qwords from x0
// up to x1 are not x2. tfrq: x0 = CNTFRQ_EL0.
tpart:  mov x23, x30
        br x7
tfill:  str x2, [x0], #8
        cmp x0, x1
        b.lo tfill
        ret
tdiff:  mov x3, x0
        mov x0, #0
1:      ldr x4, [x3], #8
        cmp x4, x2
        cinc x0, x0, ne
        cmp x3, x1
        b.lo 1b
        ret
tfrq:   mrs x0, cntfrq_el0
        ret
// tpct: x0 = CNTPCT_EL0 (the counter `clock` reads). twait: until x0 thousandths of a
// second have passed.
tpct:   mrs x0, cntpct_el0
        ret
twait:  mrs x1, cntfrq_el0
        mul x0, x0, x1
        mov x1, #1000
        udiv x0, x0, x1
        mrs x1, cntpct_el0
1:      mrs x2, cntpct_el0
        sub x2, x2, x1
        cmp x2, x0
        b.lo 1b
        ret
// taes: the 16 bytes at x0 = their AES under the round keys at x1 (0: those at RK, as `seal`
// left them).
taes:   mov x16, x30
        ldr q0, [x0]
        add x9, x28, #RK
        cmp x1, #0
        csel x9, x9, x1, eq
        bl aesr
        str q0, [x0]
        ret x16
// tkeep: the routine x7 with x0-x4 and x19-x24 as they are; then x1-x4 as it left them go
// to the 32 bytes at x6 (its x0 and flags are the call's).
tkeep:  stp x6, x30, [sp, #-16]!
        blr x7
        ldp x6, x30, [sp], #16
        stp x1, x2, [x6]
        stp x3, x4, [x6, #16]
        ret
// tkeepc: the routine at x7 is called (x0-x6 are its); x0 = 0 if it left x19-x23 as they were.
tkeepc: stp x29, x30, [sp, #-64]!
        stp x19, x20, [sp, #16]
        stp x21, x22, [sp, #32]
        str x23, [sp, #48]
        blr x7
        ldp x8, x9, [sp, #16]
        ldp x10, x11, [sp, #32]
        ldr x12, [sp, #48]
        eor x8, x8, x19
        eor x9, x9, x20
        eor x10, x10, x21
        eor x11, x11, x22
        eor x12, x12, x23
        orr x8, x8, x9
        orr x10, x10, x11
        orr x8, x8, x10
        orr x0, x8, x12
        ldp x29, x30, [sp], #64
        ret
// tcnt: x0 = the counter (with QEMU's -icount shift=0 it counts instructions: each of them
// with -cpu max, whose counter runs at 1 GHz; every 16th with cortex-a72's).
tcnt:   mrs x0, cntvct_el0
        ret

.if VIRT
// tnic: the card at work (src/virtio.s; test_virtio in unit.py is the other end of the
// wire). x0 = 2 MiB for `nicinit`, x1 = the most buffers a queue gets (`nicin1`; 0: what
// `nicinit` takes), x2 = how many frames to take, x3 = where to note each one's length and
// the sum of its bytes (two dwords), x4 = 1: the device hears of frames to send only when
// `txbuf` finds no room, and at every 32nd frame (0: also whenever nothing has come, as in
// `poll`). The frames come as in `poll`: `drain`, to the ring that the test has put at
// MYRING (HSMASK: its places),
// then `ringn` and, when one is done with, `ringd` (os.s's macros: what they keep in
// x19 and x20 waits on the stack, with the count of frames to take). Each frame goes back
// with its two addresses swapped and 1 added to every byte behind them; before the first,
// one of 14 bytes from MAC says that the card is ready. Returns when the device has sent
// them all: x0 = how often `txbuf`, `txgo`, `txkick` did not keep a register (of x0-x15,
// x18, x19, x29), or the last two the flags.
tnic:   stp x29, x30, [sp, #-48]!
        mov x19, x0
        str x2, [sp, #16]
        mov x21, x3
        mov x22, x4
        mov x23, #0
        cbz x1, 0f
        bl nicin1
        b 1f
0:      bl nicinit
1:      bl txbuf                         // first a frame of 14 bytes, from MAC (to nobody):
        mov x0, x19                      // what was sent us before the card was started is lost
        mov x24, x19
        bl ethhdr
        strh wzr, [x0]
        mov x2, #14
        bl txgo
        bl txkick
1:      bl drain
        ringn 8f
        stp x19, x20, [sp, #24]
        bl tset
        bl txbuf                         // (which may wait, and see to the card meanwhile: no flags)
        str x17, [sp, #40]               // (TSO: for `txgo`)
        mov x24, x19
        bl tchk
        ldur w2, [x25, #P_LEN]
        mov x3, #0
        mov w5, #0
3:      cmp x3, x2
        b.hs 6f
        ldrb w4, [x25, x3]
        add w5, w5, w4
        add w4, w4, #1
        mov x6, x3
        cmp x3, #12
        b.hs 5f
        sub w4, w4, #1                   // an address: as it is, to the other's place
        add x6, x3, #6
        cmp x3, #6
        b.lo 5f
        sub x6, x3, #6
5:      strb w4, [x19, x6]
        add x3, x3, #1
        b 3b
6:      stp w2, w5, [x21], #8
        bl tset
        ldur w2, [x25, #P_LEN]
        ldr x17, [sp, #40]
        bl txgo
        bl tfl
        ldur w16, [x25, #P_LEN]
        cmp x2, x16
        cinc x23, x23, ne
        add x2, x0, #2
        bl tchk
        ldp x19, x20, [sp, #24]
        ringd
        b.ne 9f
        bl txkick                        // (at every 32nd frame, as `poll` has it)
9:      ldr x16, [sp, #16]
        subs x16, x16, #1
        str x16, [sp, #16]
        b.ne 1b
        bl txkick
        b 7f
8:      add x25, x28, #FR_OFF            // none (as `poll` has it):
        cbnz x22, 1b
        mov x24, x19
        bl tset
        bl txkick
        bl tfl
        bl tchk
        b 1b
7:      ldr x16, [x28, #VTX]             // until the device has sent as many as were queued
        ldrh w17, [x16, #Q_AVAIL + 2]
        ldrh w16, [x16, #Q_USED + 2]
        cmp w16, w17
        b.ne 7b
        mov x0, x23
        add x25, x28, #FR_OFF
        ldp x29, x30, [sp], #48
        ret
.endif
// tset: a number of its own in each of x0-x15, x18, x29, and in the flags. tfl, tchk: x23
// counts the flags, and those registers, that no longer have it, and x19 if it is not what
// x24 says (they clobber x16, x17).
tset:   mov x0, #0x5a00
        .irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 29
        add x\n, x0, #\n
        .endr
        mov x16, #0xa0000000
        msr nzcv, x16
        ret
tfl:    mrs x17, nzcv
        mov x16, #0xa0000000
        cmp x17, x16
        cinc x23, x23, ne
        ret
tchk:   mov x16, #0x5a00
        cmp x0, x16
        cinc x23, x23, ne
        .irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 18, 29
        sub x17, x\n, #\n
        cmp x17, x16
        cinc x23, x23, ne
        .endr
        cmp x19, x24
        cinc x23, x23, ne
        ret

// tregs: the routine x7 with x0-x6 and x19-x24 as they are; then x0-x6 and x19-x22 as it
// left them go to the 88 bytes at x23 (which it must keep; x0 and the flags are the call's).
tregs:  str x30, [sp, #-16]!
        blr x7
        ldr x30, [sp], #16
        stp x0, x1, [x23]
        stp x2, x3, [x23, #16]
        stp x4, x5, [x23, #32]
        stp x6, x19, [x23, #48]
        stp x20, x21, [x23, #64]
        str x22, [x23, #80]
        ret
// tgeom: `geom` with x12 = x0, and what it leaves for `record`: x0 = its x9, x1 = its x8,
// x2 = its x13, x3 = its x12.
tgeom:  str x30, [sp, #-16]!
        mov x12, x0
        bl geom
        mov x0, x9
        mov x1, x8
        mov x2, x13
        mov x3, x12
        ldr x30, [sp], #16
        ret
// tseekn: `seekn` for the x3 bytes at x0.
tseekn: mov x9, x3
        b seekn
// tpick: `pick` for response x0, with x1, x2 as they are, and x10 as `record` has it (or,
// if x3 is not 0: for a site that is at x3): x0 = the form picked. (`pick` returns to x13.)
tpick:  str x30, [sp, #-16]!
        mov x12, x0
        site x10
        add x10, x10, #4
        cbz x3, 1f
        add x10, x3, #4
1:      adr x13, 2f
        b pick
2:      mov x0, x12
        ldr x30, [sp], #16
        ret
// The card's sending, for tests (in a test build virtio.s, or genet.s, calls its own `vtxbuf`,
// `vtxgo`, `vtxkick`, and these stand in their place). Where a test has put a place for frames at
// TXV: `txbuf`: x19 = the next frame's place: 8 bytes past where the qword at TXV points.
// `txgo`: the frame's length goes into those 8 bytes, and the next frame's place is 2 KiB
// on. All three leave junk in x16, x17 and the flags (what the real ones may). Where the
// qword at TXV is 0: the real ones (`tnic`).
// In an image for a card that cuts frames (TSO): `txbuf` leaves the place in x17, as the
// real one does its descriptor, and `txgo` counts on it: a frame that is not at x17 + 8 is
// the caller's own, and what the place gets is its length | 1 << 63, and where it is;
// `txkick` leaves its mark where the next frame would go.
.equ TXV, 0x41f00000
txbuf:  movz x16, #TXV >> 16, lsl #16
        ldr x19, [x16]
        cbz x19, vtxbuf
        add x19, x19, #8
.ifdef TSO
        sub x17, x19, #8
        mov x16, #0x5555555555555555
        cmn x16, x16
        ret
.else
        b tjunk
.endif
txgo:   movz x16, #TXV >> 16, lsl #16
        ldr x16, [x16]
        cbz x16, vtxgo
.ifdef TSO
        str x2, [x17]
        add x16, x17, #8
        cmp x16, x19
        b.eq 1f
        orr x16, x2, #1 << 63
        stp x16, x19, [x17]
1:      add x17, x17, #2048
        movz x16, #TXV >> 16, lsl #16
.else
        movz x16, #TXV >> 16, lsl #16
        stur x2, [x19, #-8]
        add x17, x19, #2040
.endif
        str x17, [x16]
        b tjunk
txkick: movz x16, #TXV >> 16, lsl #16
        ldr x17, [x16]
        cbz x17, vtxkick
.ifdef TSO
        mov x16, #0x3333333333333333     // (the card was told: says the place the next frame would
        str x16, [x17]                   // get, until one does)
.endif
tjunk:  mov x16, #0x5555555555555555
        mov x17, x16
        cmn x16, x16
        ret
.ifdef TSO
// tsent (for `txnow`, where a test says so: `tpatch`): the "card" has sent one more frame
// of the transmit queue (VTX: a megabyte of the test's). What `txnow` may change, and no more.
tsent:  ldr x16, [x28, #VTX]
        ldrh w17, [x16, #Q_USED + 2]
        add w17, w17, #1
        strh w17, [x16, #Q_USED + 2]
        ret
// tgo (test/bench.py): `txgo` with x17 = x20, as `txbuf` would have left it.
tgo:    mov x17, x20
        b txgo
.endif
// For test_conn and test_timer. tcon: the routine x7 with x0-x4 and x19-x24 as they are; then
// x0-x4 and x24 as it left them go to the 48 bytes at x6 (its flags are the call's).
// tv0: the same, and v0 goes to the 16 bytes at x6.
tcon:   stp x6, x30, [sp, #-16]!
        blr x7
        ldp x6, x30, [sp], #16
        stp x0, x1, [x6]
        stp x2, x3, [x6, #16]
        stp x4, x24, [x6, #32]
        ret
tv0:    stp x6, x30, [sp, #-16]!
        blr x7
        ldp x6, x30, [sp], #16
        str q0, [x6]
        ret
// tpatch: the instruction at x0 becomes a branch to x1: a routine that is not written yet,
// or not wanted in a test, is one of the mocks below from then on.
tpatch: sub x1, x1, x0
        ubfx x1, x1, #2, #26
        movz w2, #0x1400, lsl #16
        orr w1, w1, w2
        str w1, [x0]
        ic ivau, x0
        isb
        ret
// The mocks note what they see in the 32 bytes at DBG, and leave x0-x17 as no caller can
// have wanted them:
//   +0 what `msm` says (0: cc, else cs)   +1 calls of `mtx`, +2 FR's T_VAIN, +3 P_EV at the last
//   +4 calls of `mrst`                    +5 calls of `msums`, +6 RXLEN's third byte at the last
//   +7 what `mtx` does: 2: the slot is free after it, 1: it ends in `tarm`
//      (a slot that is free after a mock: no address, and C_AGE = 0xa5, as if it had gone on)
//   +8 x2 (a dword) and +12 RXLEN at the last `msums`
//   +16 x24 at the last `mtx` or `mrst`   +24 calls of `mtrash` (a qword)
// msm (for `sm`), mtx (`tcp_tx`), mrst (`tcp_reset`: the slot is free after it), msums
// (`tcp_sums`), mgeom (`geom`). (msm and mgeom keep what the real ones keep, and count as
// `mtrash`: msm all but x16, x17; mgeom all but x8-x11, x13-x17, and w13 = TXEND.)
msm:    ldrb w16, [x28, #DBG]
        cmp w16, #1
        b 1f
mgeom:  .irp n, 8, 9, 10, 11, 14, 15
        mov x\n, #0x5555555555555555
        .endr
        ldr w13, [x28, #TXEND]
1:      ldr x17, [x28, #DBG + 24]
        add x17, x17, #1
        str x17, [x28, #DBG + 24]
        mov x16, #0x5555555555555555
        mov x17, x16
        ret
mtx:    add x0, x28, #DBG
        ldrb w1, [x0, #1]
        add w1, w1, #1
        strb w1, [x0, #1]
        ldrb w1, [x25, #T_VAIN]
        strb w1, [x0, #2]
        ldrb w1, [x25, #P_EV]
        strb w1, [x0, #3]
        str x24, [x0, #16]
        ldrb w1, [x0, #7]
        tbz w1, #1, 1f
        str wzr, [x24, #C_IP]
        mov w2, #0xa5
        strb w2, [x24, #C_AGE]
1:      tbz w1, #0, mtrash
        stp x29, x30, [sp, #-16]!
        bl tarm
        ldp x29, x30, [sp], #16
        b mtrash
mrst:   add x0, x28, #DBG
        ldrb w1, [x0, #4]
        add w1, w1, #1
        strb w1, [x0, #4]
        str x24, [x0, #16]
        str wzr, [x24, #C_IP]
        mov w2, #0xa5
        strb w2, [x24, #C_AGE]
        b mtrash
msums:  add x0, x28, #DBG
        ldrb w1, [x0, #5]
        add w1, w1, #1
        strb w1, [x0, #5]
        ldurb w1, [x25, #P_LEN + 2]      // (RXLEN)
        strb w1, [x0, #6]
        str w2, [x0, #8]
        ldur w1, [x25, #P_LEN]
        str w1, [x0, #12]
        // falls through
mtrash: ldr x0, [x28, #DBG + 24]
        add x0, x0, #1
        str x0, [x28, #DBG + 24]
        mov x0, #0x5555555555555555
        mov x1, x0
        mov x2, x0
        mov x3, x0
        mov x4, x0
        mov x5, x0
        mov x6, x0
        mov x7, x0
        mov x8, x0
        mov x9, x0
        mov x10, x0
        mov x11, x0
        mov x12, x0
        mov x13, x0
        mov x14, x0
        mov x15, x0
        mov x16, x0
        mov x17, x0
        cmn x0, x0                       // (and the flags: mi, cc, vs)
        ret
// A fault: what it was (ESR, ELR, FAR) goes out in place of the results, exit code 1.
tfault: movz x20, #0x4300, lsl #16
        mrs x0, esr_el2
        mrs x1, elr_el2
        mrs x2, far_el2
        stp x0, x1, [x20], #16
        str x2, [x20], #8
        mov x21, #1
        movz x28, #0x4100, lsl #16
        add sp, x28, #STACK_OFF
        b texit
tname:  .asciz "out.bin"
        .balign 2048
tvec:   .rept 16
        b tfault
        .balign 128
        .endr

// --- For test_tcp (unit.py): the routines `tcp` calls, as the test says they are. ---
// unit.py writes `b tmk + 8 i` over the first instruction of the i-th of them. Then a call
// of it is noted (i, x0-x4, x19, x24: 8 qwords at the log's end), and what it gives is the
// next record of the test's script, 13 qwords: which results (1: x0, 2: x3, 4: x4, 8: x19,
// 16: x24; 32: there is no such record, the test ends: `ttcp`), those five, the flags, and
// twice (address, value, bytes): so many bytes of the value are written there. Of x0-x15
// and the flags, what the routine it stands for keeps (the i-th word at TMK + 0x200: bit n:
// xn, bit 16: the flags; bit 17: it changes x19 too) comes back as it was; all else that a routine may change by os.s's
// convention (x0-x17, x29) comes back changed.
// TMK: qwords: the next record, the log's end, `txbuf`'s frame, what `txgo` got (x2, x19),
// `ttcp`'s stack; from 0x100: x0-x15, the flags and x30 as a call came with them.
.equ TMK, 0x420ff000
.macro tmkat r
        movz \r, #TMK >> 16, lsl #16
        movk \r, #TMK & 0xffff
.endm
tmk:    .set tmi, 0
        .rept 32
        mov x16, #tmi
        b tmock
        .set tmi, tmi + 1
        .endr
tmock:  tmkat x17
        stp x0, x1, [x17, #0x100]
        stp x2, x3, [x17, #0x110]
        stp x4, x5, [x17, #0x120]
        stp x6, x7, [x17, #0x130]
        stp x8, x9, [x17, #0x140]
        stp x10, x11, [x17, #0x150]
        stp x12, x13, [x17, #0x160]
        stp x14, x15, [x17, #0x170]
        mrs x14, nzcv
        stp x14, x30, [x17, #0x180]
        add x15, x17, #0x200
        ldr w12, [x15, x16, lsl #2]      // x12 = what it keeps
        ldp x14, x15, [x17]
        stp x16, x0, [x15], #16
        stp x1, x2, [x15], #16
        stp x3, x4, [x15], #16
        stp x19, x24, [x15], #16
        str x15, [x17, #8]
        ldr x5, [x14]
        tbnz x5, #5, tmend
        add x16, x14, #13 * 8
        str x16, [x17]
        ldr x0, [x14, #56]
        add x1, x14, #64
        ldr x2, [x14, #72]
        bl copy
        ldr x0, [x14, #80]
        add x1, x14, #88
        ldr x2, [x14, #96]
        bl copy
        ldp x5, x6, [x14]                // Its results: x0, x3 and x4 are "kept", as given
        ldp x7, x8, [x14, #16]
        tbz x5, #0, 1f
        str x6, [x17, #0x100]
        orr x12, x12, #1
1:      tbz x5, #1, 1f
        str x7, [x17, #0x118]
        orr x12, x12, #8
1:      tbz x5, #2, 1f
        str x8, [x17, #0x120]
        orr x12, x12, #16
1:      ldp x6, x7, [x14, #32]
        tbz x12, #17, 2f                 // (one that changes x19 too: junk there, unless given)
        movz x19, #0xdead, lsl #16
        movk x19, #19
2:      tbz x5, #3, 1f
        mov x19, x6
1:      tbz x5, #4, 1f
        mov x24, x7
1:      ldr x6, [x14, #48]
        tbz x12, #16, 1f
        ldr x6, [x17, #0x180]            // (the flags as they were)
1:      msr nzcv, x6
        ldr x30, [x17, #0x188]
        mov x16, x12
        .irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        movz x\n, #0xdead, lsl #16
        movk x\n, #\n
        tbz x16, #\n, 1f
        ldr x\n, [x17, #0x100 + 8 * \n]
1:
        .endr
        movz x29, #0xdead, lsl #16
        ret
// tmtxb, tmtxg: `txbuf` and `txgo` for the test: they keep what the real ones keep.
tmtxb:  tmkat x16
        ldr x19, [x16, #16]
        ret
tmtxg:  tmkat x16
        stp x2, x19, [x16, #24]
        ret
// ttcp: the routine x7 (x0-x6 and x24 are its): x0 = 0 if it left x19-x23 as they were and
// came back; 1 << 32 if `tmock` ended it, because it called more than the script has.
ttcp:   stp x29, x30, [sp, #-64]!
        stp x19, x20, [sp, #16]
        stp x21, x22, [sp, #32]
        str x23, [sp, #48]
        tmkat x16
        mov x17, sp
        str x17, [x16, #40]
        blr x7
        ldp x8, x9, [sp, #16]
        ldp x10, x11, [sp, #32]
        ldr x12, [sp, #48]
        eor x8, x8, x19
        eor x9, x9, x20
        eor x10, x10, x21
        eor x11, x11, x22
        eor x12, x12, x23
        orr x8, x8, x9
        orr x10, x10, x11
        orr x8, x8, x10
        orr x8, x8, x12
        cmp x8, #0
        cset x0, ne
        ldp x29, x30, [sp], #64
        ret
tmend:  ldr x17, [x17, #40]
        mov sp, x17
        ldp x19, x20, [sp, #16]
        ldp x21, x22, [sp, #32]
        ldr x23, [sp, #48]
        mov x0, #1 << 32
        ldp x29, x30, [sp], #64
        ret
// tcpl: `copy` for each of the triples at x0 (to, from, bytes); a zero ends them.
tcpl:   mov x17, x30
        mov x15, x0
1:      ldr x0, [x15], #8
        cbz x0, 2f
        ldp x1, x2, [x15], #16
        bl copy
        b 1b
2:      ret x17

.if VIRT
// --- For test_tcpnet (unit.py): the whole of it on the wire, as `poll` runs it. ---
// tnet: x0 = 2 MiB for `nicinit` (`tables` and `secrets` have been called); then `poll`'s
// loop: every frame that comes goes to our ring and through `tcp`, and when there is none, what is due
// (`txkick`, `tidle`, `tqrun`, `stock`), until a frame for port 81 has come (the test's
// last), or for x2 seconds. First a frame of 14 bytes says that the card is ready.
tnet:   stp x29, x30, [sp, #-16]!
        mrs x22, cntfrq_el0
        mul x22, x22, x2
        mov x19, x0
        bl nicinit
        bl txbuf
        mov x0, x19
        bl ethhdr
        strh wzr, [x0]
        mov x2, #14
        bl txgo
        mrs x3, cntpct_el0
        add x22, x22, x3
1:      bl drain
        ringn 2f                         // (x19, w20: the ring's, up to `ringd`)
        ldrh w21, [x25, #36]             // (as it came: `tcp` turns it)
        bl tcp
        ringd
        mov w1, #0x5100
        cmp w21, w1
        b.ne 1b
        mov x22, #0
2:      bl txkick
        add x25, x28, #FR_OFF
        bl tidle
        bl tqrun
        ldr w0, [x28, #POOLN]
        cbnz w0, 3f
        bl stock
3:      mrs x3, cntpct_el0
        cmp x3, x22
        b.lo 1b
        ldp x29, x30, [sp], #16
        ret
.endif

// --- For test_ring and test_pair (unit.py): more than one processor. ---
// tring: `ringn` (poll.s's macros, which have x19 and x20); x0 = where it says the frame
// is (x25), or 0 if it says there is none; and if there is one, `ringd`. tx25: x0 = x25.
// trtcp: see there. tbd: `bdrain` with a number in each of x0-x15, x18, x29 (`tset`): x0 =
// how many of them it did not keep.
tring:  ringn 1f
        mov x0, x25
        ringd
        b 2f
1:      mov x0, #0
2:      add x25, x28, #FR_OFF            // (as `poll` has it before anything else wants FR)
        ret
tx25:   mov x0, x25
        ret
// trtcp: a turn of `poll`: `ringn`, the frame through `tcp` where it lies, `ringd`. x0 =
// where that was, or 0 if the ring had none.
trtcp:  stp x30, xzr, [sp, #-32]!
        stp x19, x20, [sp, #16]
        ringn 1f
        str x25, [sp, #8]
        bl tcp
        ringd
1:      add x25, x28, #FR_OFF
        ldp x19, x20, [sp, #16]
        ldr x0, [sp, #8]
        ldr x30, [sp], #32
        ret
tbd:    stp x29, x30, [sp, #-32]!
        stp x23, x24, [sp, #16]
        mov x23, #0
        bl tset
        mov x24, x19
        bl bdrain
        bl tchk
        mov x0, x23
        ldp x23, x24, [sp, #16]
        ldp x29, x30, [sp], #32
        ret

// Two processors at once (QEMU -smp 2). What they share, at x20 (the test's): qwords
//   +0 the round that may begin (the first one's word)   +8 the round the second is done with
//   +16 the second one's x25, +24 its sp, +32 its routine (called with x20)
//   +40 rounds   +48 a slot, +56 its first eight bytes when a round begins
//   +64 the second one's frame as it came (128 bytes), +72 where its frames go (TXV)
//   +80 a count (`tlock`); two dwords (`trace`): how often the slot went to the taker, and
//   how often its owner kept it   +88 not 0: something that must not be
// tp1on: the second processor starts (PSCI, as `cpus` does it) at tp1: the fixed registers
// as the first has them (the same x28: what it does there is its own, or the same), then
// its routine, and when that is back, +8 says -1.
tp1on:  movz w0, #0x0003
        movk w0, #0xc400, lsl #16        // CPU_ON
        mov x1, #1
        adr x2, tp1
        mov x3, x20
        smc #0
        ret
tp1:    mov x20, x0
        mov x0, #0x33ff
        msr cptr_el2, x0
        adr x0, tvec
        msr vbar_el2, x0
        movz x1, #0x4010, lsl #16        // (the first one's table)
        msr ttbr0_el2, x1
        mov x0, #0xff
        msr mair_el2, x0
        movz x0, #0x3520
        movk x0, #0x8080, lsl #16
        msr tcr_el2, x0
        isb
        mov x0, #0x1835
        movk x0, #0x30c5, lsl #16
        msr sctlr_el2, x0
        isb
        movz x28, #0x4100, lsl #16
        adrp x27, robase
        add x27, x27, #:lo12:robase
        movz x26, #0x4120, lsl #16
        ldp x25, x0, [x20, #16]
        mov sp, x0
.ifndef CRYPTO
        bl sboxinit
.endif
        ldr x0, [x20, #32]
        blr x0
        mov x0, #-1
        add x1, x20, #8
        stlr x0, [x1]
1:      wfi
        b 1b
// tlock (x0 = what they share): both processors, so many rounds each (+40): `txbuf`, the
// card's own (TXV is 0), on a queue that is only memory; then, as the one that has the
// queue: the frame's place must be the one the count of frames so far (+80) gives, and
// that count goes up by one, slowly; the "device" has sent everything; `txgo`. x0 = +88.
.if VIRT
tlock:  stp x29, x30, [sp, #-16]!
        mov x20, x0
        bl tp1on
        bl tlw
        add x1, x20, #8
1:      ldar x0, [x1]                    // until the second is done too
        cbz x0, 1b
        ldr x0, [x20, #88]
        ldp x29, x30, [sp], #16
        ret
tlw:    mov x23, x30
        ldr x22, [x20, #40]
1:      bl txbuf
        ldr x9, [x20, #80]
        ldr x10, [x28, #VTXB]
        and x11, x9, #0xff
        add x10, x10, x11, lsl #11
        cmp x10, x19
        b.eq 2f
        str x19, [x20, #88]              // (not the place: two had the queue at once)
2:      mov w10, #40
3:      subs w10, w10, #1
        b.ne 3b
        add x9, x9, #1
        str x9, [x20, #80]
        ldr x10, [x28, #VTX]
        strh w9, [x10, #Q_USED + 2]      // (sent, with the one that is about to be queued)
        mov x2, #60
        bl txgo
        subs x22, x22, #1
        b.ne 1b
        ret x23
.endif

// trace (x0 = what they share): a slot that changes hands, or does not, +40 times. Each
// round the slot (+48) is its owner's again and long quiet (+56), and the second
// processor's frame, which makes a new connection that can only go there, is in its FR
// as it came (+64). Then, each after a while of its own: the second calls `tcp`, and the
// first, whose FR has a frame of the owner's, `hold`. When both are done: `hold` said eq
// if and only if the slot still has the owner's address and port; if not, +88 counts it.
// +80: how often the taker got it, +84: how often the owner kept it. x0 = +88.
trace:  stp x29, x30, [sp, #-16]!
        mov x20, x0
        adr x0, trw
        str x0, [x20, #32]
        bl tp1on
        mov x19, #1
1:      ldp x24, x0, [x20, #48]
        str x0, [x24]
        ldp x1, x3, [x20, #64]
        ldr x0, [x20, #16]
        mov x2, #128
        bl copy
        movz x1, #TXV >> 16, lsl #16
        str x3, [x1]
        stlr x19, [x20]                  // (all that is there before the second begins)
        add w0, w19, w19, lsl #3         // a while: 13 r mod 4096 times round
        add w0, w0, w19, lsl #2
        and w0, w0, #0xfff
2:      subs w0, w0, #1
        b.pl 2b
        bl hold
        cset w21, eq
        add x1, x20, #8
3:      ldar x0, [x1]
        cmp x0, x19
        b.ne 3b
        ldr x0, [x24]
        ldr x1, [x20, #56]
        eor x0, x0, x1
        tst x0, #0xffffffffffff
        cset w22, eq                     // 1: the owner's still
        cmp w21, w22
        b.eq 4f
        ldr x0, [x20, #88]
        add x0, x0, #1
        str x0, [x20, #88]
4:      add x0, x20, #80
        ldr w1, [x0, x21, lsl #2]
        add w1, w1, #1
        str w1, [x0, x21, lsl #2]
        add x19, x19, #1
        ldr x0, [x20, #40]
        cmp x19, x0
        b.ls 1b
        ldr x0, [x20, #88]
        ldp x29, x30, [sp], #16
        ret
trw:    mov x23, x30
        mov x19, #1
1:      ldar x0, [x20]
        cmp x0, x19
        b.ne 1b
        add w0, w19, w19, lsl #2         // a while: 5 r mod 1024 times round
        and w0, w0, #0x3ff
2:      subs w0, w0, #1
        b.pl 2b
        bl tcp
        add x1, x20, #8
        stlr x19, [x1]
        add x19, x19, #1
        ldr x1, [x20, #40]
        cmp x19, x1
        b.ls 1b
        ret x23

.if !VIRT
// --- For test_genet (unit.py): the Pi's card (src/genet.s). Its registers are RAM here
// (plat.inc), and the card is unit.py between the calls, or the second processor. ---
// t89: the routine x6 with x8 = x4 and x9 = x5 (what `nicinit` has there for `gtab` and
// `mdio`; x0-x3 as they are); then x4, x5 = what it left in x8, x9.
t89:    str x30, [sp, #-16]!
        mov x8, x4
        mov x9, x5
        blr x6
        mov x4, x8
        mov x5, x9
        ldr x30, [sp], #16
        ret
// tx26: the routine x6 with x26 = x5, and all else as it is. (A real start has x26 SHARED
// into the first processor's BSS, and the card's block behind that BSS: start.s. Here x26
// is a block's first byte, which hides what a routine makes of x26's low bits.)
tx26:   stp x26, x30, [sp, #-16]!
        mov x26, x5
        blr x6
        ldp x26, x30, [sp], #16
        ret
// tsend: a frame goes out as a caller sends one: `txbuf`, the x2 bytes at x0 put where it
// said, `txgo` (the card's own: TXV is 0). x0 = how often one of the two did not keep a
// register (`tset`, `tchk`: x0-x15, x18, x29, and `txgo` x19), x1 = where `txbuf` said.
tsend:  stp x29, x30, [sp, #-48]!
        stp x23, x24, [sp, #16]
        stp x0, x2, [sp, #32]
        mov x23, #0
        bl tset
        bl txbuf                         // (which may wait, and so may `txgo`: back to its `bl`)
        mov x24, x19
        bl tchk
        ldp x1, x2, [sp, #32]
        mov x0, x19
        bl copy
        bl tset
        ldr x2, [sp, #40]
        bl txgo
        ldr x16, [sp, #40]
        cmp x2, x16
        cinc x23, x23, ne
        add x2, x0, #2
        bl tchk
        mov x0, x23
        mov x1, x24
        ldp x23, x24, [sp, #16]
        ldp x29, x30, [sp], #48
        ret
// Two processors (QEMU -smp 2): the second is the card, where a test needs one that does
// something by itself. What they share, at x20 (qwords; the first five as `tp1` has them):
//   +0 not 0: the card stops (the first one's word)   +8 -1: it has (`tp1`)
//   +16 its x25, +24 its sp, +32 its routine: tgcard
//   +40 -> TDMA's two counts (frames sent | put in), +48 -> RDMA's (put in | taken out)
//   +56 -> the transmit descriptors, +64 -> MDIO_CMD
//   +72 -> what the PHY says: a halfword for each read, in the order the reads come
//   +80 -> where each command to the PHY is noted as it came (dwords)
//   +88 -> how many frames the card sends each time it finds the ring full (bytes; 0: 256)
//   +96 -> where each frame it sends is noted: its descriptor's first word, and of its
//          bytes the sum s = 33 s + byte (dwords)
//   +104 frames that are still to come in: one each time the ring is full
//   +112 how often it was
//   +120 not 0: the lock is another's until the first has waited for it (0 again: it has)
//   +128 TDMA's producer index when that lock was given back
//   +136 -> the firmware's mailbox (0: none): its status at 0x18, where it reads at 0x20,
//           where it answers at 0; +144 -> what it answers: eight bytes each time
// tgon (x0 = that): the card starts. tgoff (x0 = that): it stops, and has when this returns.
// tgcard: a command to the PHY that says START_BUSY is noted and done: a read gets its 16
// bits, and START_BUSY is off. When all 256 transmit buffers are the card's (which is when
// the first processor can only wait): it takes the transmit lock, which must be there to
// take then, and keeps it for a while, so the first one waits for that too; a frame comes
// in meanwhile (RDMA's count: the test has put it there), and the card waits until the
// first has taken it out, which only `bdrain` does there; then it sends as many frames as
// the script says, each as its descriptor and its buffer are at that time. And +120: the
// lock is taken (by the test) while there is room: a frame comes in, and only when the
// first has taken that out, so it waits, is the lock free again; +128 = what the first
// had put in by then. And the firmware, where the test says its mailbox is full and
// empty (bits 31 and 30 of the status): it is full for a while, and loses what is written
// to it then; once a message is there (not 0), it stays empty for a while more, though
// what would be the answer can be read; then it has an answer that is not to this message
// for a while; and then the answer to it, which is only then in the message.
tgon:   mov x20, x0
        adr x1, tgcard
        str x1, [x20, #32]
        b tp1on
tgoff:  mov x1, #1
        stlr x1, [x0]
        add x1, x0, #8
1:      ldar x2, [x1]
        cbz x2, 1b
        ret
.macro tgwait
        mov w2, #0x80000
77:     subs w2, w2, #1
        b.ne 77b
.endm
tgcard: ldp x21, x22, [x20, #40]
1:      ldar x0, [x20]
        cbnz x0, 9f
        ldr x3, [x20, #136]              // the firmware's mailbox, where the test has one
        cbz x3, 16f
        ldr w0, [x3, #0x18]
        tbz w0, #31, 14f                 // full: for a while (what is written to it then is
        tgwait                           // lost), and then no more
        str wzr, [x3, #0x20]
        and w0, w0, #~(1 << 31)
        str w0, [x3, #0x18]
14:     tbz w0, #30, 16f                 // empty: until a message has been written, and for
        ldr w1, [x3, #0x20]              // a while after that, whatever may be read there
        cbz w1, 16f                      // (the word that came)
        str w1, [x3]
        tgwait
        mvn w2, w1
        str w2, [x3]
        str wzr, [x3, #0x18]             // then an answer is there, but to something else,
        tgwait
        and x4, x1, #0x7ffffff0          // and then the one to this: in the message (which
        ldr x5, [x20, #144]              // is where the word says, less the channel and bit
        ldr x6, [x5], #8                 // 31: this machine's memory has bit 30), at 20, the
                                         // next eight bytes of the test's; here the word
        str x5, [x20, #144]
        stur x6, [x4, #20]
        str w1, [x3]
16:     ldr x3, [x20, #64]               // the PHY
        ldr w0, [x3]
        tbz w0, #29, 3f
        ldr x1, [x20, #80]
        str w0, [x1], #4
        str x1, [x20, #80]
        tbz w0, #27, 2f                  // (2 << 26: a read)
        ldr x1, [x20, #72]
        ldrh w2, [x1], #2
        str x1, [x20, #72]
        bfi w0, w2, #0, #16
2:      and w0, w0, #~(1 << 29)
        str w0, [x3]
3:      ldr x0, [x20, #120]              // the lock is another's (the test has written it so)
        cbz x0, 13f
        ldr w0, [x22]                    // while there is room: a frame comes in,
        add w1, w0, #1
        bfxil w0, w1, #0, #16
        str w0, [x22]
12:     ldar x0, [x20]                   // (the test is over, and nobody ever waited)
        cbnz x0, 9f
        ldp w0, w1, [x22]                // and when the first has taken it out, which it
        eor w0, w0, w1                   // does only where it waits,
        tst w0, #0xffff
        b.ne 12b
        ldr w0, [x21, #4]                // what it has put in so far is noted,
        str x0, [x20, #128]
        str xzr, [x20, #120]
        stlr wzr, [x26]                  // and the lock is free
13:     ldp w0, w1, [x21]                // the transmit ring: sent | put in
        sub w1, w1, w0
        and w1, w1, #0xffff
        cmp w1, #256
        b.ne 1b
        ldr x0, [x20, #112]
        add x0, x0, #1
        str x0, [x20, #112]
4:      ldaxr w0, [x26]                  // TXLOCK
        cbnz w0, 4b
        stlxr w0, w26, [x26]
        cbnz w0, 4b
        ldr x0, [x20, #104]
        cbz x0, 5f
        sub x0, x0, #1
        str x0, [x20, #104]
        ldr w0, [x22]                    // (16 bits of count; what is above them stays)
        add w1, w0, #1
        bfxil w0, w1, #0, #16
        str w0, [x22]
5:      mov w0, #0x8000
6:      subs w0, w0, #1
        b.ne 6b
        stlr wzr, [x26]
7:      ldp w0, w1, [x22]                // until the first has taken it out
        eor w0, w0, w1
        tst w0, #0xffff
        b.ne 7b
        ldr x4, [x20, #88]
        ldrb w5, [x4], #1
        str x4, [x20, #88]
        cbnz w5, 8f
        mov w5, #256
8:      ldr w0, [x21]                    // the next to send: its descriptor,
        and w1, w0, #0xff
        add w1, w1, w1, lsl #1
        ldr x2, [x20, #56]
        add x2, x2, x1, lsl #2
        ldp w6, w7, [x2]                 // its length and flags; its buffer
        lsr w8, w6, #16
        mov w9, #0
        cbz w8, 11f
10:     ldrb w10, [x7], #1
        add w9, w9, w9, lsl #5
        add w9, w9, w10
        subs w8, w8, #1
        b.ne 10b
11:     ldr x1, [x20, #96]
        stp w6, w9, [x1], #8
        str x1, [x20, #96]
        add w1, w0, #1
        bfxil w0, w1, #0, #16
        str w0, [x21]
        subs w5, w5, #1
        b.ne 8b
        b 1b
9:      ret
// tgtwo (x0 = what they share, x1 = a list): both processors send at once, each the frames
// of its own list (where | bytes, a pair of qwords each, until 0) by `tsend`, and each from
// memory of its own, as on the Pi: +40 -> the second one's list, +48 its x28 (where CPUN
// is not 0: its `bdrain` does nothing), +56 how often it found a register not kept.
// x0 = how often the first did.
tgtwo:  stp x29, x30, [sp, #-16]!
        mov x20, x0
        mov x21, x1
        adr x1, tgw2
        str x1, [x20, #32]
        bl tp1on
        bl tgw
        add x1, x20, #8
1:      ldar x2, [x1]                    // until the second is done too
        cbz x2, 1b
        ldp x29, x30, [sp], #16
        ret
tgw2:   ldp x21, x28, [x20, #40]
        mov x24, x30
        bl tgw
        str x0, [x20, #56]
        ret x24
tgw:    str x30, [sp, #-16]!
        mov x22, #0
1:      ldp x0, x2, [x21], #16
        cbz x0, 2f
        bl tsend
        add x22, x22, x0
        b 1b
2:      mov x0, x22
        ldr x30, [sp], #16
        ret
.endif
