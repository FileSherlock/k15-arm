// timer.s: `tarm`, `tqslot`, `tqrun`, `tnote`, `tidle`, `clock` — the connections that are
// owed something, the SYNs of late, and the clock (port of ../k15/src/timer.asm).
//
// In this file: x24 = the connection's slot, x25 = FR; `tarm`, `tqslot` and `tnote` leave x3
// and x8-x15 alone. A place in the queue or among the SYNs is a number and a mask: no
// packet's number goes past the tables (`tables` made them of TMMASK + 1 places).

// (What is loaded as a pair lies in os.s as a pair; one store sets T_TRY (the TCP header's
// length and flags: 0), P_WIN, P_MORE and P_EV.)
// How often in a row a connection has been sent to in vain is byte T_VAIN of its entry, and
// of the frame `tqrun` makes of it: the IP header's TTL, where `tcp` puts the pseudo header's
// zero. So a frame of its client's says 0, and `tarm` takes the count with the frame.
.if (TQT - TQH - 4) | (TMT - TMF - 8) | (TMMASK - THAND - 4) | (TNOW - TMMASK - 4)
  .error "timer.s takes TQH | TQT, TMF | TMT, THAND | TMMASK | TNOW for neighbours"
.endif
.if (P_WIN - T_TRY - 2) | (P_MORE - P_WIN - 4) | (P_EV - P_MORE - 1)
  .error "timer.s takes P_WIN, P_MORE and P_EV for bytes 2, 6 and 7 behind T_TRY"
.endif
.if (F_FIN - 2) | (P_ACK - P_SEQ - 4)
  .error "timer.s takes F_FIN for bit 1, and P_SEQ | P_ACK for neighbours"
.endif

// tarm: connection x24 is owed something: an ack is outstanding, or it has more to get than
// its client takes for now. It joins this processor's queue of such connections, as the
// first 64 bytes of the frame in hand (which say who the client is and how to reach it)
// with, in place of what is of no use in them, the time, the client's ack as it is, how
// often in a row it has been sent to in vain (T_VAIN, as the frame has it), and how long it
// waits the first time (C_RTO); and, for when it is due (`tqrun`), no flags, a window of 0,
// P_MORE = 0 and P_EV = E_RTO. `tqrun` looks at them when the processor has nothing else
// to do. A connection is in the queue once (F_ARMED: the caller's to look at); if the queue
// is full, it does not join, and its next packet tries again.
// Keeps x3 and x8-x15 (FR too); clobbers x0-x2, x4-x7, x16, x17, v0-v3.
tarm:   mov x17, x30
        bl tqtail                        // x0 = the queue's next place, w6 = how many wait,
        cmp w6, w5                       // w5 = how many places there are, less 1, w7 = the time
        b.hi 9f                          // full
        mov x1, x25
        bl tqput                         // (then x0 = behind the place)
        ldr w5, [x24, #C_ACK]
        ldrb w4, [x24, #C_RTO]
        mov x6, #E_RTO << 56
        stur w7, [x0, #T_TIME - 64]
        stur w5, [x0, #T_ACK - 64]
        stur x6, [x0, #T_TRY - 64]
        sturb w4, [x0, #T_RTO - 64]
        ldrb w4, [x24, #C_FL2]
        orr w4, w4, #F_ARMED
        strb w4, [x24, #C_FL2]
9:      ret x17

// tqslot: x0 = the queue's place for number w4 (which counts on for ever: the places go
// round); w5 = TMMASK, w7 = TNOW. Keeps all but x0, x5, x7, x16 (w4 too).
// tqtail: the same for the queue's next place: w4 = how many have been put in (TQT), and
// w6 = how many of them wait. (Clobbers x4 and x6 as well.)
// tqput: the 64 bytes at x1 are that place's, and it is one of the queue's (x0, w4 as
// `tqtail` left them). cp64: only the copy. Then x0 and x1 are behind them; both clobber
// v0-v3 (and `tqput`: x4), and nothing else.
tqtail: ldp w6, w4, [x28, #TQH]          // how many have been taken out, how many put in
        sub w6, w4, w6
        // falls through
tqslot: ldp w5, w7, [x28, #TMMASK]
        and w0, w4, w5
        ldr x16, [x28, #TQB]
        add x0, x16, x0, lsl #6
        ret
tqput:  add w4, w4, #1
        str w4, [x28, #TQT]
cp64:   ldp q0, q1, [x1], #32
        ldp q2, q3, [x1], #32
        stp q0, q1, [x0], #32
        stp q2, q3, [x0], #32
        ret

// tqrun: the connection that has been in that queue the longest (if there is one). If it
// has not waited as long as its round trip says yet (C_RTO, in units of 1/64 s: a quarter
// of a second for a client nearby; twice as long for each time it has been sent to in
// vain, up to 16 s), it goes to the back. If it has: its frame is put where a frame from
// its client would be, and if the client then has everything, that is that; if its ack
// has moved since, it joins the queue afresh; if not, what it asks for is sent again, as
// for a client that asks (E_RTO in `tcp_tx`). Only when there is nothing else to do: while
// frames wait, the client's ack may be one of them. And not for ever: after six times in
// vain, a client from which nothing at all has come for a minute or two (C_AGE) is told
// that its connection is no more (`tcp_reset`), and it is no more. (Or every client that
// vanished in the middle of a response would be sent to every 16 s for as long as we are
// up, and keep one of the queue's 4 n places: with all of them taken, nobody's timer runs.)
// TNOW is as `tidle` has just read it. Clobbers x0-x17, v0-v7, x24, FR.
// (x3 = where to return, until the connection is in hand: `tqslot`, `tqtail`, `tqput`,
// `cp64`, `find` and `hold` keep it. Then the stack has it, above what C_AGE said.)
.ifdef RACE
// RACEWAIT age (make RACE=n IDLE=1 CAP=32, for tools/racetest.sh): `tqrun`, with a connection
// in hand that has been quiet for long enough to be taken (\age: its C_AGE as it was), stops
// there for up to 32 s, or until another processor has made the slot its own and has just
// taken that connection's first request: the moment at which going on as if the slot were
// still ours shows. RACE=1: before `tqrun` has said "in use" (`hold`), 2: after.
// Clobbers x16, x17, x30 and the flags.
.macro RACEWAIT age
        ldrb w16, [x28, #NOW]
        sub w16, w16, \age
        and w16, w16, #0xff
        cmp w16, #IDLE
        b.ls .Lrw3\@
        stp x19, x20, [sp, #-16]!
        mrs x19, cntfrq_el0
        lsl x19, x19, #5
        mrs x16, cntpct_el0
        add x19, x19, x16                // until then at most
        mov w20, #0
.Lrw1\@:
        bl bdrain
        mrs x16, cntpct_el0
        cmp x16, x19
        b.hs .Lrw2\@
        ldr w16, [x24, #C_ST]
        cmp w16, #2
        b.hs .Lrw4\@
        mov w20, #1                      // (below 2: it is another's, before its first request)
        b .Lrw1\@
.Lrw4\@:
        cbz w20, .Lrw1\@
.Lrw2\@:
        ldp x19, x20, [sp], #16
.Lrw3\@:
.endm
.endif
tqrun:  ldp w4, w6, [x28, #TQH]          // how many have been taken out, how many put in
        cmp w4, w6
        b.eq 9f                          // nobody waits
        mov x3, x30
        add w7, w4, #1
        str w7, [x28, #TQH]
        bl tqslot                        // (w7 = the time)
        mov x1, x0                       // x1 = the one that has waited the longest
        ldur w8, [x1, #T_TIME]
        sub w7, w7, w8                   // so long
        ldrb w8, [x1, #T_RTO]
        ldrb w9, [x1, #T_VAIN]
        lsl w8, w8, #5                   // how long it waits the first time, in ticks,
        lsl w8, w8, w9                   // and this time
        cmp w7, #1 << 15                 // (16 s is the longest wait there is)
        ccmp w7, w8, #2, lo
        b.hs 2f
        bl tqtail                        // not yet: to the back
        bl tqput
1:      ret x3
2:      mov x0, x25                      // it is due: its frame as if it had just come, with
        bl cp64                          // a window of 0 and P_EV = E_RTO (`tarm`: what the
        str wzr, [x25, #P_ADV]           // client took then, it need not take now: on the timer's
        bl find                          // word nothing new goes), and an ack that moves nothing.
        b.cs 1b                          // (The connection is no more,
.ifdef RACE
  .if RACE == 1
        ldrb w17, [x24, #C_AGE]
        RACEWAIT w17
  .endif
.endif
        bl hold                          // or its slot another's by now.) In use from here on, as
        b.ne 1b                          // for a packet of its client's. But this is none: when the
        stp x4, x3, [sp, #-16]!          // client was last heard is kept, and put back at the end
.ifdef RACE
  .if RACE == 2
        RACEWAIT w4
  .endif
.endif
        ldrb w12, [x24, #C_FL2]
        and w12, w12, #~F_ARMED
        strb w12, [x24, #C_FL2]
        bl sm                            // (keeps x0-x15)
        b.cc 5f                          // (another connection of that client's)
        bl geom                          // w13 = TXEND (keeps x4 and x12)
        ubfx w5, w12, #1, #1             // (F_FIN: our FIN takes a number too)
        add w13, w13, w5
        ldr w5, [x24, #C_ACK]
        cmp w13, w5
        b.eq 5f                          // (it has everything)
        ldrb w6, [x25, #T_VAIN]
        ldur w7, [x25, #T_ACK]
        cmp w5, w7
        csinc w6, wzr, w6, ne            // w6 = times in vain: one more, or none if its ack
        b.eq 3f                          // has moved since
        strb wzr, [x25, #P_EV]           // (it is getting on: nothing is sent again)
3:      cmp w6, #6
        b.ls 4f
        mov w6, #6                       // (16 s at a time from here on.) And a client that has
        ldrb w5, [x28, #NOW]             // said nothing at all for a minute or two while we sent
        sub w5, w5, w4                   // to it in vain (w4: `hold`) has gone: that was the
        adr x30, 5f                      // connection. (One that takes no more for now, and says
        tst w5, #0xfe                    // so each time it is sent to, stays.) `tcp_reset` comes
        b.ne tcp_reset                   // back to where `tcp_tx` does: the slot is free then,
                                         // and `own` sees that it is
4:      strb w6, [x25, #T_VAIN]          // (`tarm` takes it from there)
        bl tcp_tx
5:      bl own                           // The slot, if it still is this connection's (that may
        ldp x4, x30, [sp], #16           // have been its end), says again when its client was
        b.ne 9f                          // last heard: a slot the timer alone keeps busy is a
        add x9, x24, #C_AGE              // quiet one, to be taken when there is no room (at
        stlrb w4, [x9]                   // once, by any processor: `stlrb`, see `tcp`'s `.Lmake`)
9:      ret

// The one thing we send unasked: a SYN-ACK again. We keep no connection for a SYN, so a
// lost SYN-ACK costs the client a second, and after that a retransmission timeout of
// seconds for the rest of the connection (it has sent its SYN twice, so it has no round
// trip to go by). Instead the SYNs of late are kept: 4 n places (`tables`), a client's
// picked by its hash, whatever was there is gone. A connection made takes its SYN out
// (`tcp`: the place's time becomes 0). A polling loop with no frame to handle goes round
// the places, 8 a turn (`tidle`), and a SYN that is still there after a quarter of a
// second goes through `tcp` once more, as if it had just come, three times at most.
// Only then: while frames wait, the client's answer may be one of them. No more than one
// such a tick (1/2048 s): a flood of SYNs from made-up addresses gets one SYN-ACK each as
// before, and at most two thousand a second on top.
// A place (TMF, 128 bytes): two dwords, its length and what RXLEN says when it is answered
// again (the length | which of its three times that is, 1 to 3, << 16), then the frame as
// it is in FR (P_SEQ and P_ACK as `tcp` has turned them: `tidle` turns them back). Its
// time (TMT): when it came, never 0, which says there is none.

// tnote: keep the SYN in FR (whose hash is in HKO), if it is no longer than 120 bytes
// (they are 74) and may be answered again: it is the client's own (the third byte of
// RXLEN is 0, as `rput` wrote it), or one of ours, answered again for the
// first or the second time (that byte: which time, as `tidle` put it; 3: no more).
// Keeps x3 and x8-x15, x17 (FR too); clobbers x0-x2, x4-x7, x16.
tnote:  ldurh w2, [x25, #P_LEN]
        cmp w2, #120
        b.hi 9b                          // (`tqrun`'s ret)
        ldur w4, [x25, #P_LEN]
        add w4, w4, #1 << 16             // (RXLEN for the next time)
        tbnz w4, #18, 9b
        ldr w5, [x28, #HKO + 12]
        ldp w6, w7, [x28, #TMMASK]       // (and TNOW)
        and w5, w5, w6                   // its place
        ldp x0, x6, [x28, #TMF]
        orr w7, w7, #1
        str w7, [x6, x5, lsl #2]
        add x0, x0, x5, lsl #7
        stp w2, w4, [x0], #8
        mov x1, x25
        b copy

// tidle: the clock is read (TNOW, NOW), and the next 8 places of the SYNs of late are
// looked at, or as many as it takes to find one that has waited long enough. That one is
// answered again, through `tcp_sums` (x2 = its TCP header's length, which is all a SYN
// has), with RXLEN = its length | which time this is (1 to 3) << 16 (`tnote`); one at
// most, and none in a tick that has had one.
// (Each processor has the places of its number, those of the frames that come to it,
// `rput`: THAND starts as CPUN, `apgo`, and moves on by the processors that take frames.)
// Clobbers x0-x17 and whatever `tcp` does.
tidle:  mov x17, x30
        bl clock                         // w4 = now
        ldp x8, x6, [x28, #TMF]          // the SYNs, and when they came
        ldp w7, w5, [x28, #THAND]        // how far we are; how many places, less 1
        ldr w12, [x26, #NCPUA]           // (so far apart are ours)
        add w13, w7, w12, lsl #3         // (8 of them on)
1:      and w9, w7, w5
        add w7, w7, w12
        ldr w10, [x6, x9, lsl #2]
        sub w11, w4, w10                 // how long it has been there, if anything is (signed:
        cmp w11, #512                    // one noted this very tick may be a tick ahead)
        ccmp w10, #0, #4, ge             // (ne: this one)
        ccmp w7, w13, #4, eq             // (ne: not this one, and not the last: on. eq, with cs:
        b.ne 1b                          // that was the last, w7 is w13; with cc: this one)
        str w7, [x28, #THAND]
        b.cs 9f                          // (none was)
        ldr w11, [x28, #TLAST]
        cmp w4, w11
        b.eq 9f
        str w4, [x28, #TLAST]
        str wzr, [x6, x9, lsl #2]        // out of its place,
        add x1, x8, x9, lsl #7
        ldp w2, w5, [x1], #8             // its length, and RXLEN: that | which time this is << 16
        stur w5, [x25, #P_LEN]
        mov x0, x25
        bl copy                          // into FR,
        ldur x4, [x25, #P_SEQ]
        rev32 x4, x4                     // as it came: `tcp` had turned these two round
        stur x4, [x25, #P_SEQ]
        ldrb w2, [x25, #46]
        lsr w2, w2, #2
        and w2, w2, #0x3c                // (as `tcp` has it where the checksum has been found
        mov x30, x17                     // right: a SYN is its header)
        b tcp_sums
9:      ret x17

// clock: w4 (and TNOW) = the time in ticks of 1/2048 s: the processor's counter by CNTDIV
// (what it counts in a tick: `tables`; x4 has the bits above it too); NOW = the time in
// units of 64 s. Keeps all but x3 and x4 (the flags too).
.if HZ
clock:  mrs x4, cntvct_el0               // (hz: the virtual one, under KVM)
.else
clock:  mrs x4, cntpct_el0
.endif
        ldr x3, [x28, #CNTDIV]
        udiv x4, x4, x3
        str w4, [x28, #TNOW]
        lsr x3, x4, #17
        strb w3, [x28, #NOW]
        ret
