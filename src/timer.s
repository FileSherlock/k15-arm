// timer.s: `tarm`, `tqslot`, `tqrun`, `tnote`, `tidle`, `clock` — the connections that are
// owed something, the SYNs of late, and the clock (port of ../k15/src/timer.asm).
//
// In this file: x24 = the connection's slot, x25 = FR; `tarm`, `tqslot` and `tnote` leave x3
// and x8-x15 alone. A place in the queue or among the SYNs is a number and a mask: no
// packet's number goes past the tables (`tables` made them of TMMASK + 1 places).

// (What is loaded as a pair lies in os.s as a pair; one store sets P_WIN, P_MORE and P_EV.)
.if (TQT - TQH - 4) | (TMT - TMF - 8) | (TMMASK - THAND - 4) | (TNOW - TMMASK - 4)
  .error "timer.s takes TQH | TQT, TMF | TMT, THAND | TMMASK | TNOW for neighbours"
.endif
.if (P_MORE - P_WIN - 4) | (P_EV - P_MORE - 1)
  .error "timer.s takes P_MORE and P_EV for bytes 4 and 5 behind P_WIN"
.endif
.if (F_FIN - 2) | (P_ACK - P_SEQ - 4)
  .error "timer.s takes F_FIN for bit 1, and P_SEQ | P_ACK for neighbours"
.endif

// tarm: connection x24 is owed something: an ack is outstanding, or it has more to get than
// its client takes for now. It joins this processor's queue of such connections, as the
// first 64 bytes of the frame in hand (which say who the client is and how to reach it)
// with, in place of what is of no use in them, the time, the client's ack as it is, how
// often in a row it has been sent to in vain (TQTRY), and how long it waits the first time
// (C_RTO). `tqrun` looks at them when the processor has nothing else to do. A connection
// is in the queue once (F_ARMED: the caller's to look at); if the queue is full, it does
// not join, and its next packet tries again.
// Keeps x3 and x8-x15 (FR too); clobbers x0-x2, x4-x7, x16, x17.
tarm:   mov x17, x30
        bl tqtail                        // x0 = the queue's next place, w6 = how many wait,
        cmp w6, w5                       // w5 = how many places there are, less 1, w7 = the time
        b.hi 9f                          // full
        mov x1, x25
        bl tqput                         // (then x0 = behind the place)
        ldr w5, [x24, #C_ACK]
        ldrb w6, [x28, #TQTRY]
        ldrb w4, [x24, #C_RTO]
        stur w7, [x0, #T_TIME - 64]
        stur w5, [x0, #T_ACK - 64]
        sturb w6, [x0, #T_TRY - 64]
        sturb w4, [x0, #T_RTO - 64]
        ldrb w4, [x24, #C_FL2]
        orr w4, w4, #F_ARMED
        strb w4, [x24, #C_FL2]
9:      ret x17

// tqslot: x0 = the queue's place for number w4 (which counts on for ever: the places go
// round), x2 = its size, 64; w5 = TMMASK, w7 = TNOW. Keeps all but x0, x2, x5, x7, x16
// (w4 too).
// tqtail: the same for the queue's next place: w4 = how many have been put in (TQT), and
// w6 = how many of them wait. (Clobbers x4 and x6 as well.)
// tqput: the 64 bytes at x1 are that place's, and it is one of the queue's (x0, x2, w4 as
// `tqtail` left them). Then x0 and x1 are behind them. Clobbers x0-x2, x4, x16.
tqtail: ldp w6, w4, [x28, #TQH]          // how many have been taken out, how many put in
        sub w6, w4, w6
        // falls through
tqslot: ldp w5, w7, [x28, #TMMASK]
        and w0, w4, w5
        ldr x16, [x28, #TQB]
        add x0, x16, x0, lsl #6
        mov x2, #64
        ret
tqput:  add w4, w4, #1
        str w4, [x28, #TQT]
        b copy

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
// `copy`, `find` and `hold` keep it. Then the stack has it, above what C_AGE said.)
tqrun:  ldp w4, w6, [x28, #TQH]          // how many have been taken out, how many put in
        cmp w4, w6
        b.eq 9f                          // nobody waits
        mov x3, x30
        add w7, w4, #1
        str w7, [x28, #TQH]
        bl tqslot                        // (w7 = the time, x2 = 64)
        mov x1, x0                       // x1 = the one that has waited the longest
        ldur w8, [x1, #T_TIME]
        sub w7, w7, w8                   // so long
        ldrb w8, [x1, #T_RTO]
        ldrb w9, [x1, #T_TRY]
        lsl w8, w8, #5                   // how long it waits the first time, in ticks,
        lsl w8, w8, w9                   // and this time
        cmp w7, #1 << 15                 // (16 s is the longest wait there is)
        ccmp w7, w8, #2, lo
        b.hs 2f
        bl tqtail                        // not yet: to the back
        bl tqput
1:      ret x3
2:      mov x0, x25                      // it is due: its frame as if it had just come,
        bl copy
        str wzr, [x25, #P_ADV]           // with an ack that moves nothing, a window of 0 (what
        mov x4, #E_RTO << 40             // the client took when that frame came, it need not
        str x4, [x25, #P_WIN]            // take now: on the timer's word nothing new goes),
        bl find                          // and P_MORE = 0, P_EV = E_RTO
        b.cs 1b                          // (the connection is no more,
        bl hold                          // or its slot another's by now.) In use from here on, as
        b.ne 1b                          // for a packet of its client's. But this is none: when the
        stp x4, x3, [sp, #-16]!          // client was last heard is kept, and put back at the end
        ldrb w4, [x24, #C_FL2]
        and w4, w4, #~F_ARMED
        strb w4, [x24, #C_FL2]
        bl sm
        b.cc 5f                          // (another connection of that client's)
        bl geom
        ldr w4, [x28, #TXEND]
        ldrb w5, [x24, #C_FL2]
        ubfx w5, w5, #1, #1              // (F_FIN: our FIN takes a number too)
        add w4, w4, w5
        ldr w5, [x24, #C_ACK]
        cmp w4, w5
        b.eq 5f                          // (it has everything)
        ldrb w6, [x25, #T_TRY]
        ldur w7, [x25, #T_ACK]
        cmp w5, w7
        csinc w6, wzr, w6, ne            // w6 = times in vain: one more, or none if its ack
        b.eq 3f                          // has moved since
        strb wzr, [x25, #P_EV]           // (it is getting on: nothing is sent again)
3:      cmp w6, #6
        b.ls 4f
        mov w6, #6                       // (16 s at a time from here on.) And a client that has
        ldrb w4, [x28, #NOW]             // said nothing at all for a minute or two while we sent
        ldrb w5, [sp]                    // to it in vain has gone: that was the connection. (One
        sub w4, w4, w5                   // that takes no more for now, and says so each time it
        adr x30, 5f                      // is sent to, stays.) `tcp_reset` comes back to where
        tst w4, #0xfe                    // `tcp_tx` does: the slot is free then, and `own` sees
        b.ne tcp_reset                   // that it is
4:      strb w6, [x28, #TQTRY]
        bl tcp_tx
        strb wzr, [x28, #TQTRY]
5:      bl own                           // The slot, if it still is this connection's (that may
        ldp x4, x30, [sp], #16           // have been its end), says again when its client was
        b.ne 9f                          // last heard: a slot the timer alone keeps busy is a
        strb w4, [x24, #C_AGE]           // quiet one, to be taken when there is no room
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
// A place (TMF, 128 bytes): two dwords, its length and which of its three times the next
// one is (1 to 3), then the frame as it is in FR (P_SEQ and P_ACK as `tcp` has turned
// them: `tidle` turns them back). Its time (TMT): when it came, never 0, which says there
// is none.

// tnote: keep the SYN in FR (whose hash is in HKO), if it is no longer than 120 bytes
// (they are 74) and may be answered again: it is the client's own (TTRY = 0), or one of
// ours, answered again for the first or the second time (TTRY: which time; 3: no more).
// Keeps x3 and x8-x15, x17 (FR too); clobbers x0-x2, x4-x7, x16.
tnote:  ldr w2, [x28, #RXLEN]
        cmp w2, #120
        b.hi 9f
        ldrb w4, [x28, #TTRY]
        add w4, w4, #1                   // (the next time)
        tbnz w4, #2, 9f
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
9:      ret

// tidle: the clock is read (TNOW, NOW), and the next places of the SYNs of late are looked
// at, up to the next multiple of 8: one that has waited long enough? Then it is answered
// again, through `tcp_sums` (x2 = its TCP header's length, which is all a SYN has), with
// TTRY = which time this is (1 to 3); one at most, and none in a tick that has had one.
// (One processor: the places are all its own. With more, each has those of its number,
// THAND * processors + CPUN.) Clobbers x0-x17 and whatever `tcp` does.
tidle:  str x30, [sp, #-16]!
        bl clock                         // w4 = now
        ldp x8, x6, [x28, #TMF]          // the SYNs, and when they came
        ldp w7, w5, [x28, #THAND]        // how far we are; how many places, less 1
1:      and w9, w7, w5
        add w7, w7, #1
        str w7, [x28, #THAND]
        ldr w10, [x6, x9, lsl #2]
        sub w11, w4, w10                 // how long it has been there, if anything is (signed:
        cmp w11, #512                    // one noted this very tick may be a tick ahead)
        ccmp w10, #0, #4, ge
        b.ne 2f
        tst w7, #7
        b.ne 1b
9:      ldr x30, [sp], #16
        ret
2:      ldr w11, [x28, #TLAST]
        cmp w4, w11
        b.eq 9b
        str w4, [x28, #TLAST]
        str wzr, [x6, x9, lsl #2]        // out of its place,
        add x1, x8, x9, lsl #7
        ldp w2, w5, [x1], #8             // its length, and which time this is
        strb w5, [x28, #TTRY]
        str w2, [x28, #RXLEN]
        mov x0, x25
        bl copy                          // into FR,
        ldur x4, [x25, #P_SEQ]
        rev32 x4, x4                     // as it came: `tcp` had turned these two round
        stur x4, [x25, #P_SEQ]
        ldrb w2, [x25, #46]
        lsr w2, w2, #2
        and w2, w2, #0x3c                // (as `tcp` has it where the checksum has been found
        bl tcp_sums                      // right: a SYN is its header)
        strb wzr, [x28, #TTRY]
        b 9b

// clock: x4 (and TNOW) = the time in ticks of 1/2048 s: the processor's counter by CNTDIV
// (what it counts in a tick: `tables`); NOW = the time in units of 64 s. Keeps all but x3
// and x4 (the flags too).
clock:  mrs x4, cntpct_el0
        ldr x3, [x28, #CNTDIV]
        udiv x4, x4, x3
        str w4, [x28, #TNOW]
        lsr x3, x4, #17
        strb w3, [x28, #NOW]
        mov w4, w4
        ret
