// poll.s: `poll`, `ethhdr` — the polling loop, and what every frame we send begins with
// (port of ../k15/src/poll.asm). The card is in virtio.s (PLAT=virt) or genet.s (the Pi 4):
// `nicinit`, `nicrx`, `txbuf`, `txgo`, `txkick`. `reset` is in start.s.

// poll: the processor's life: a frame from the card through `tcp`, and when there is none,
// what is due. Never returns.
poll:   bl nicrx                         // a frame into FR, its length in RXLEN (eq: none)
        b.eq 1f
        bl tcp
        b poll
1:      bl txkick                        // none: tell the card what we have queued for it,
        bl tidle                         // see who has waited too long for an ack,
        bl tqrun
        ldr w0, [x28, #POOLN]            // and get on with the next signatures if there are
        cbnz w0, poll                    // none left
        bl stock
        b poll

// ethhdr: at x0 (which moves on by 12) the start of a frame to the sender of the one in FR:
// to its address, from ours. Clobbers x1.
ethhdr: ldur x1, [x25, #6]
        str x1, [x0], #6                 // (two bytes too many, which ours cover)
        ldr w1, [x28, #MAC]
        str w1, [x0], #4
        ldrh w1, [x28, #MAC + 4]
        strh w1, [x0], #2
        ret
