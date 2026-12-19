// poll.s: `cpus`, `poll`, `apgo`, `rput`, `bdrain`, `ethhdr`, `reset` — the other
// processors' start, the polling loop, the rings frames reach each processor through (what
// a ring is, and `ringn`, `ringd`: os.s), what every frame we send begins with, and the
// machine's end (port of ../k15/src/poll.asm, of setup.asm's start of the processors and
// of start.asm's reset).
// The card is in virtio.s (PLAT=virt), vpci.s (hz) or genet.s (the Pi 4): `nicinit`,
// `drain`, `txbuf`, `txgo`, `txkick`.

// cpus: where `setup` ends (`secrets` falls through to here: this file begins with it):
// the other processors are started, and counted. It does not return: it falls through to
// `poll`. Clobbers x0-x4, x16, x19.
// Each of the others gets a copy of our BSS as it is now: all that boot has made (the
// tables' places, the keys of `prf` and of every key schedule, the curves' tables, the
// card's notes), and nothing yet of what must not be the same on two processors (the
// nonces of `stock`: none have been made). Then they are told to come (`apstart`), each
// takes a number (`apgo`), and after 1/32 s we see how many did. Frames go to the largest
// power of two of us (NCPUA; NCPUM: that, less 1); who took a number later, or is the
// third of three, gets none.
// What the others read was written before they were told: the copies before the `dmb`,
// and so before the word that tells them (a Pi: GO, which is in memory before the event
// that makes them look: `dsb`; virt: PSCI's call).
cpus:   add x0, x28, #CPUBSS >> 12, lsl #12
        mov x1, x28
        mov x2, #(MAXCPU - 1) * CPUBSS
        bl copy                          // (upwards: each copy is made from the one before it)
        dmb ish
.if VIRT
        mov x19, #MAXCPU - 1             // PSCI's CPU_ON for processors 3 to 1 (for the one we
2:      movz w0, #0x0003                 // are, or one the machine does not have, that is an
        movk w0, #0xc400, lsl #16        // error; 0 is on, or stays off): each begins at
        mov x1, x19                      // `apstart`, with x0 = 1
        adr x2, apstart
        mov x3, #1
.if HZ
        hvc #0                           // (hz: EL1, under KVM)
.else
        smc #0
.endif
        subs x19, x19, #1
        b.ne 2b
.else
        str x0, [x0, #GO]                // (x0 = behind the last copy: the card's block, start.s)
        dsb sy
        sev
.endif
        bl clock
        mov w19, w4
3:      bl clock
        sub w0, w4, w19
        tbz w0, #6, 3b                   // (64 ticks)
        ldr w0, [x26, #NCPU]             // so many others came; with us k = 1 to 4, of which
        add w0, w0, #1                   // the largest power of two take frames: that less 1
        lsr w1, w0, #1                   // is k >> 1 | k >> 2
        orr w1, w1, w0, lsr #2
        add w2, w1, #1
        stp w1, w2, [x26, #NCPUM]        // (and NCPUA, which is what the others wait for: `apgo`)
        // falls through

// poll: the processor's life: the first one empties the card into the rings (`drain`); then
// each takes a frame of its own ring through `tcp`, where it lies (`ringn`, `ringd`: os.s;
// x25, and x19 and w20 are the ring's meanwhile, which `tcp` keeps), and when there is none,
// does what is due, in FR (x25 is the ring's until then: neither `drain` nor `dhask` looks
// at it). If frames keep coming, a virtio card is told of ours every 32 of them. Never
// returns.
// A turn that found nothing to do ends in a `nap` (not hz): the processor stands still, its
// clock stopped, until something wakes it, 38 us later at most (start.s, `apstart`: on a Pi
// the counter's event stream ends the `wfe`; in QEMU the EL2 timer's interrupt ends a `wfi`).
// So a frame waits up to that long in the card, and up to that long again in the ring of
// another processor; and a processor with nothing to do runs a turn of some hundred
// instructions 26,000 times a second, in place of all it can run.
// Not while NAPQ connections or more wait for an ack: `tqrun` looks at one of them a turn,
// and with a nap in each, 256 take 10 ms to go round (a C_RTO's unit is 16). Nor while
// the next signatures are to be made (`stock`). (make NAPQ=0: never, to measure against.)
.ifndef NAPQ
  .equ NAPQ, 256
.endif
.macro nap
.if VIRT
        ldr x0, [x28, #CNTDIV]           // 5/64 of a tick: 38 us
        add x0, x0, x0, lsl #2
        lsr x0, x0, #6
        msr cnthp_tval_el2, x0
        mov w0, #1
        msr cnthp_ctl_el2, x0            // (on, not masked: its line goes up when the time has come,
        wfi                              // or is up already)
        msr cnthp_ctl_el2, xzr           // (and down again)
.else
        wfe
.endif
.endm
poll:   ldr w0, [x28, #CPUN]
        cbnz w0, 1f
        bl drain                         // (the first processor's: before every frame it handles)
.ifndef OURIP
        bl dhask                         // (its too: if it is time, for an address, or to keep ours)
.endif
1:      ringn 2f
        bl tcp
        ringd
.if VIRT
        b.ne poll
2:      bl txkick                        // the card hears what we have queued for it (it keeps the
        b.lo poll                        // flags: lo after the 32nd frame, hs when there is none).
.else
        b poll                           // (the Pi's card has heard of each: `txgo`)
2:
.endif
        add x25, x28, #FR_OFF            // None: x25 is FR again, and it is time to see who has
        bl tidle                         // waited too long for an ack,
        bl tqrun
.ifdef MON
        bl mon                           // (make MON=1: what port 80 shows, once a second)
.endif
        ldr w0, [x28, #POOLN]            // and to get on with the next signatures if there are
.if HZ
        cbnz w0, poll                    // none left
        bl stock
        b poll
.else
        cbnz w0, 3f                      // none left;
        bl stock
        b poll
3:      ldp w0, w1, [x28, #TQH]          // or, with few who wait (taken out, put in), to rest
        sub w0, w1, w0
        cmp w0, #NAPQ
        b.hs poll
        count 0, w0
        nap
        b poll
.endif

// apgo: where another processor goes on (from `apstart`: its MMU is on, x26-x28 are the
// first processor's). It takes the next number, in one step (no two get the same; and no
// more than MAXCPU - 1 are ever told to come: `cpus`), and with it its memory: the BSS that
// `cpus` made for it, a copy of the first's, in which its ring and its queue of waiting
// connections are RSTEP further on for each number, and its two hands start at its number
// (`hsnew`, `tidle`); the S-box in v16-v31. Then it lives off the frames the first
// processor puts in its ring. Never returns.
.if MAXCPU != 4 || HSNEXT - CPUN != 4 || MYRING - TQB != 8
  .error "poll.s: `cpus` counts up to four; `apgo` writes CPUN | HSNEXT and TQB | MYRING as pairs"
.endif
apgo:   add x1, x26, #NCPU
1:      ldaxr w19, [x1]
        add w19, w19, #1
        stlxr w2, w19, [x1]
        cbnz w2, 1b
        add x28, x28, x19, lsl #21
        add sp, x28, #STACK_OFF
        add x25, x28, #FR_OFF
        stp w19, w19, [x28, #CPUN]       // (and HSNEXT: its handshake buffers, `hsnew`)
        str w19, [x28, #THAND]           // (its SYNs of late: `tidle`)
.ifndef CRYPTO
        bl sboxinit
.endif
.if DRBG
        bl seed                          // (its own generator: the BSS has a copy of the first's)
.endif
        ldr w0, [x28, #RSTEP]
        umull x0, w0, w19
        ldp x1, x2, [x28, #TQB]          // (and MYRING)
        add x1, x1, x0
        add x2, x2, x0
        stp x1, x2, [x28, #TQB]
2:      ldr w0, [x26, #NCPUA]            // Until the first processor has counted us: so many
        cbz w0, 2b                       // take frames. One that gets none has nothing to do,
        cmp w19, w0                      // and must not go through the motions either: its
        b.lo poll                        // turn at the SYNs of late (`tidle`) would be at
                                         // another's.
// rest: a processor with nothing to do, for good.
rest:   wfi
        b rest

// rput (in the card's `drain`): the frame of w2 bytes (1514 at most) at x1, in the card's
// buffer, goes into the ring of the processor whose connection it is: copied in 64s, so up
// to 63 bytes more are read and written. Which processor: the hash of its addresses and
// ports says (`prf`, of the frame as it came: its last word, of which `find` takes the
// places of a client's early segment and its SYN of late; those are then that processor's
// too), among the 2^k that take frames (NCPUM). With one processor nothing is hashed. A
// ring that is full loses the frame: its client sends again.
// Clobbers x0-x2, x5, x6, x9, v0-v7 and the flags; keeps x30 (on the stack, round `prf`,
// and NCPUM with it).
.macro rput
        ldp x0, x6, [x28, #MYRING]       // (ours: the first processor's; and HSMASK: n - 1)
        ldr w9, [x26, #NCPUM]
        cbz w9, .Lrp1\@
        // --- whose frame it is: this is the one place that says ---
.ifndef OURIP                            // (UDP over IPv4 is the first processor's: it may be a
        ldrh w5, [x1, #12]               // DHCP server's answer, and the one who asks is the
        cmp w5, #8                       // one who knows what was asked, and the only one to
        ldrb w5, [x1, #23]               // change what is known: `dhcp`)
        ccmp w5, #17, #0, eq
        b.eq .Lrp1\@
.endif
        stp x30, x9, [sp, #-16]!         // (and NCPUM)
        bl prf                           // (keeps all but x5, x9 and v1-v7; IPv6: `prf6`)
        ldp x30, x5, [sp], #16
        umov w9, v0.s[3]
        and w9, w9, w5
        // ---
        ldr w5, [x28, #RSTEP]
        umaddl x0, w9, w5, x0            // that processor's ring
.Lrp1\@:
        ldr w5, [x0]                     // frames put in (ours to count),
        add x9, x0, #64
        ldar w9, [x9]                    // frames taken out (see above)
        sub w9, w5, w9
        cmp w9, w6
        b.hi .Lrp3\@                     // n of them wait: full
        and w6, w5, w6
        add x6, x0, x6, lsl #11
        add x6, x6, #2048 + 16           // its place: the frame, and before it
        stur w2, [x6, #P_LEN]            // the length
.Lrp2\@:
        ld1 {v0.16b-v3.16b}, [x1], #64
        st1 {v0.16b-v3.16b}, [x6], #64
        subs w2, w2, #64
        b.hi .Lrp2\@
        add w5, w5, #1
        stlr w5, [x0]                    // (see above: the frame is all there before this)
.ifdef MON
        b .Lrp4\@
.Lrp3\@: count 3, w5                    // (make MON=1: one more frame lost)
.Lrp4\@:
.else
.Lrp3\@:
.endif
.endm

// bdrain: `drain`, from the middle of what takes long (the X25519 ladder, a nonce of
// `stock`, a frame of records; waiting for the transmit queue: `txbuf`, the Pi's `txgo`),
// on whichever processor: the card's own ring is small (256), and what does not fit there
// is lost on the wire. On the first processor: what has come goes on to the rings; on
// another: nothing.
// Keeps every register but x16, x17, v0-v7 and the flags (x0-x7 and x9 are all a card's
// `drain` has of the others: it is written to get by with those).
// It lies behind the card's code, which ends in `txwait` and falls through to it: a
// macro, for that, and the last line of virtio.s, vpci.s and genet.s.
.macro bdrainm
bdrain: ldr w16, [x28, #CPUN]
        cbnz w16, 9f
        stp x30, x0, [sp, #-80]!
        stp x1, x2, [sp, #16]
        stp x3, x4, [sp, #32]
        stp x5, x6, [sp, #48]
        stp x7, x9, [sp, #64]
        bl drain
        ldp x1, x2, [sp, #16]
        ldp x3, x4, [sp, #32]
        ldp x5, x6, [sp, #48]
        ldp x7, x9, [sp, #64]
        ldp x30, x0, [sp], #80
9:      ret
.endm

// ethhdr: at x0 (which moves on by 12) the start of a frame to the sender of the one in FR:
// to its address, from ours; and two bytes of junk behind that, where the caller puts the
// frame's type. x1 = our card's address (its low six bytes: `nd` takes it from there).
ethhdr: ldur x1, [x25, #6]
        str x1, [x0], #6                 // (two bytes too many, which ours cover)
        ldr x1, [x28, #MAC]
        str x1, [x0], #6                 // (and two more: MAC's six are followed by two)
        ret

// reset: the machine's end, from any state (MMU on or off; a fault's way here is `_start`):
// it starts anew. A Pi: the watchdog, set to 10 ticks (150 us), and a full reset when it
// runs out. virt: PSCI's SYSTEM_RESET. Never returns. (On a Pi it ends in `rest`, until the
// watchdog does it; the other processors run on until then.)
reset:
.if VIRT
        movz w0, #0x0009
        movk w0, #0x8400, lsl #16
.if HZ
        hvc #0                           // (hz: EL1, under KVM)
.else
        smc #0
.endif
        b .
.else
        li x0, PM_BASE
        li w1, PM_PASS|10
        str w1, [x0, #PM_WDOG]
        add w1, w1, #0x20 - 10           // PM_PASS | 0x20: a full reset
        str w1, [x0, #PM_RSTC]
        b rest
.endif
