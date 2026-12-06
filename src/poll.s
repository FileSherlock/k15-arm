// poll.s: `poll`, `ethhdr`, `reset` — the polling loop, what every frame we send begins
// with, and the machine's end (port of ../k15/src/poll.asm and of start.asm's reset). The
// card is in virtio.s (PLAT=virt) or genet.s (the Pi 4): `nicinit`, `nicrx`, `txbuf`,
// `txgo`, `txkick`.

// poll: the processor's life: a frame from the card through `tcp`, and when there is none,
// what is due. Never returns. (Its way in is `poll`: the `tcp` in front of it is for a
// frame that came, which then goes on to the next.)
1:      bl tcp
poll:   bl nicrx                         // a frame into FR, its length in RXLEN (eq: none)
        b.ne 1b
.if VIRT
        bl txkick                        // none: tell the card what we have queued for it
.endif                                   // (genet's has nothing to tell: `txgo` has),
        bl tidle                         // see who has waited too long for an ack,
        bl tqrun
        ldr w0, [x28, #POOLN]            // and get on with the next signatures if there are
        cbnz w0, poll                    // none left
        bl stock
        b poll

// ethhdr: at x0 (which moves on by 12) the start of a frame to the sender of the one in FR:
// to its address, from ours; and two bytes of junk behind that, where the caller puts the
// frame's type. Clobbers x1.
ethhdr: ldur x1, [x25, #6]
        str x1, [x0], #6                 // (two bytes too many, which ours cover)
        ldr x1, [x28, #MAC]
        str x1, [x0], #6                 // (and two more: MAC's six are followed by two)
        ret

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
