// mon.s: `mon` — what port 80 shows of the machine (make MON=1; other systems have nothing
// of it): the numbers at MONV (os.s says which), which `respond` (seg.s) writes over the end
// of port 80's answer for whoever asks, and tools/mon.py reads there. No packet has a part
// in them but by being counted (`count`: `poll`, `rput`, `handshake`, `record`).

// mon: the first processor's, in a turn of `poll` that found no frame: once a second the
// numbers are made anew (while it has no such turn they stay as they are, the time too).
// Any other processor: nothing.
// Another processor's counts are read as they happen to be, a plain `ldr` of what it
// writes with a plain `str`: each is a number that count had, and nothing but what port 80
// shows depends on which.
// A Pi: the temperature and the throttling are the firmware's to say, on its property
// channel, as our address is (genet.s: `nicinit`). Nothing waits for it here: each second
// takes the answer to the question of the second before, if it has come, and asks again
// (a question still on its way then is written over with the same question; an answer
// lost that way shows as no temperature for a second). The message lies in the card's
// block (not cached; 8 MiB behind our BSS: start.s), in its second megabyte, which the
// card has no part of.
// Clobbers x0-x9, x17 and the flags.
mon:    ldr w0, [x28, #CPUN]
        cbnz w0, 9f
        mov x17, x30
        bl clock                         // (x4 = the time in ticks of 1/2048 s; keeps all but x3)
        mov x30, x17
        lsr x4, x4, #11
        ldr w0, [x26, #M_UP]
        cmp w0, w4
        b.eq 9f                          // (the same second still)
        str w4, [x26, #M_UP]
        add x1, x26, #M_NAP
        add x2, x28, #MONC               // a processor's counts: ours, then the others'
        ldr w3, [x26, #NCPU]             // (which all have a BSS, whether they take frames or not)
        mov w5, #0
        mov w6, #0
1:      ldp w7, w8, [x2]                 // its naps, its handshakes,
        ldr w9, [x2, #8]                 // its requests
        str w7, [x1], #4
        add w5, w5, w8
        add w6, w6, w9
        add x2, x2, #CPUBSS
        subs w3, w3, #1
        b.pl 1b
        ldr w7, [x28, #MONC + 12]        // (the frames lost are ours to count: `rput`)
        stp w5, w6, [x26, #M_HS]         // (and M_REQ)
        str w7, [x26, #M_LOST]
.if !VIRT
        movz x8, #MBOX_HI, lsl #16
        movk x8, #MBOX & 0xffff
        add x9, x28, #0x900, lsl #12     // the message
        ldr w0, [x8, #0x18]
        tbnz w0, #30, 2f                 // (the mailbox is empty: no answer)
        ldr w0, [x8]                     // (taken out; it is ours: nobody else asks)
        dsb ld                           // (the answer, then what it says: as `nicinit`)
        ldr w1, [x9, #24]                // 1/1000 degrees
        ldr w2, [x9, #40]
        stp w1, w2, [x26, #M_TEMP]       // (and M_THR)
2:      mov x1, #48                      // The question, 48 bytes: tag 0x00030006, "get
        movz x2, #0x0006                 // temperature", with room for 8 bytes (which one: 0,
        movk x2, #0x0003, lsl #16        // then its answer); tag 0x00030046, "get throttled",
        movk x2, #8, lsl #32             // with room for 4 (0: what it says has occurred
        movz x3, #0x0046, lsl #32        // stays said); the rest is zeros
        movk x3, #0x0003, lsl #48
        mov w4, #4
        stp x1, x2, [x9]
        stp xzr, x3, [x9, #16]
        stp x4, xzr, [x9, #32]
        ldr w0, [x8, #0x18]
        tbnz w0, #31, 9f                 // (the mailbox is full: next second)
        orr w1, w9, #0xc0000000          // where the firmware sees that memory,
        orr w1, w1, #8                   // and the channel
        dsb st                           // (the message in memory first: as `nicinit`)
        str w1, [x8, #0x20]
.endif
9:      ret
