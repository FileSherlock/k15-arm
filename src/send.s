// send.s: `sm`, `ackno`, `geom`, `sendseg`, `sendrun` — the segments of the response a
// connection is in the middle of (port of ../k15/src/send.asm). A frame of ours is one
// segment, and one record; where the card cuts frames into segments (TSO, os.s), many
// records go in one frame, each of them a segment once the card has cut it (`sendrun`).
//
// In this file: x25 = the frame in hand, x24 = the connection's slot.

// sm: cs if connection x24 is a TLS one whose client has had our flight: what it gets from
// then on is cut from the response in hand (`tcp`); cc if not.
// Clobbers x16, x17 and the flags, and nothing else (`tcp` counts on x0-x15 around it).
sm:     ldrb w16, [x25, #P_PORTS + 2]    // (port 443, not 80: its slot has no C_ST)
        cbz w16, 1f
        ldp w17, w16, [x24, #C_ACK]      // w17 = C_ACK, w16 = C_ST
        cbz w16, 1f
        ldr w16, [x24, #C_RS]
        sub w16, w17, w16                // the client's ack is not before the response's start:
        mvn w16, w16                     // bit 31 of the difference is clear
1:      cmn w16, w16                     // (cs: bit 31 is set; 0: cc)
        ret

// ackno: w0 = what we acknowledge to the client of connection x24: all it sent, or all but
// the last byte (F_DEFER: `tcp_send`). Clobbers x16 and nothing else, not even the flags
// (`tcp` counts on x1-x4 around it).
ackno:  ldr w0, [x24, #C_NXT]
        ldrb w16, [x24, #C_FLG]
        ubfx w16, w16, #F_DEFER_BIT, #1
        sub w0, w0, w16
        ret

// geom: the response connection x24 has in hand, and how it is cut: a segment has TXM bytes
// (the client's choice, see MSSTAB) and holds one record, of which TXP bytes are the
// response's. The response is the TXL bytes at TXBLOB (or only their head: bit 15 of C_AS),
// goes in TXN records, and its last byte has the sequence number before TXEND.
// The site is where x27 says (os.s: `site`), and C_AS is ours (`record`): a number of the
// response table.
// Gives x9 = the response table, w8 = TXN, w13 = TXEND, w10 = C_FLG, w15 = C_SR (`record`);
// clobbers x11, x14, x16 and x17 too, and nothing else.
geom:   ldrb w10, [x24, #C_FLG]
        ubfx w14, w10, #2, #2
        add x11, x27, #MSSTAB - robase
        ldrh w14, [x11, x14, lsl #1]     // w14 = TXM,
        sub w11, w14, #22                // w11 = TXP: without a record's header, the byte that
        stp w14, w11, [x28, #TXM]        // says what it holds, and its tag
        ldrh w8, [x24, #C_AS]
        site x17                         // (x17 = SITE)
        ldr w9, [x27, #DESC - robase + D_AT_OFF]
        add x9, x17, x9                  // x9 = the response table
        ubfiz x14, x8, #4, #15
        add x14, x9, x14                 // its entry: where it is, its length, its head's length
        ldp w15, w16, [x14]
        tbz w8, #15, 1f
        ldr w16, [x14, #8]               // (only the head)
1:      add x15, x17, x15
        str x15, [x28, #TXBLOB]
        add w8, w16, w11
        sub w8, w8, #1
        udiv w8, w8, w11                 // so many records,
        stp w16, w8, [x28, #TXL]
        mov w13, #22
        madd w13, w8, w13, w16           // and with what they add, so many bytes on the wire
        ldp w15, w14, [x24, #C_SR]       // (w14 = C_RS)
        add w13, w13, w14
        str w13, [x28, #TXEND]
        ret

// sendseg: the segment of the response in hand (`geom`) that begins with sequence number w4
// goes out: the record that byte is in, sealed at OB, from that byte on; behind the
// response's last byte: our FIN, if the connection is closed, and nothing if it is not.
// C_SND moves on if this is further than we had sent; E_SENT says that something went.
// A record is made from the site's bytes and the connection's key alone, and has the number
// its place in the response gives it: the same record every time it is sent.
// sendrun: more of the response goes out, from w4 = C_SND on (`tcp` has seen that the
// client takes the next record): the same, where the card does not cut frames for us.
// Clobbers x0-x17, x19 and the flags.
.ifdef TSO
// Where it does (TSO: w0 is not 0, which says `tcp`: the card cuts what goes the way the
// frame in hand came): all the records that end before TXLIM, which is as far as the
// client takes it for now, up to as many as a frame of 64 KiB holds, in one frame of this
// processor's own. A record is a segment, so the card cuts where we would have, and what
// is lost on the way is one record, made again as ever (`sendseg`). If there is only one
// record to go (the response's last may be a short one, which no multiple of a segment
// counts in): `sendseg`. (Clobbers x29 too.)
sendrun:
        cbz w0, sendseg
        ldp w13, w12, [x28, #TXEND]      // w13 = TXEND, w12 = TXLIM
        ldp w8, w2, [x28, #TXM]          // w8 = TXM, w2 = TXP
        sub w6, w12, w4                  // From w4 on: what the client takes for now,
        mov w7, #BIGPAY
        cmp w6, w7
        csel w6, w6, w7, lo              // or what a frame holds,
        udiv w6, w6, w8
        mul w6, w6, w8                   // in whole records (none that reaches further),
        sub w7, w13, w4
        cmp w6, w7
        csel w6, w6, w7, lo              // or what is left of the response:
        cmp w6, w8                       // w6 bytes. One record: as ever, which is what
        b.hi .Lrun                       // follows
.else
sendrun:
.endif
sendseg:
        ldr w13, [x28, #TXEND]
        ldp w12, w5, [x24, #C_SR]        // w12 = C_SR, w5 = C_RS
        sub w6, w4, w5                   // how far into the response's bytes on the wire that is,
        sub w7, w13, w5                  // of so many
        cmp w6, w7
        b.hs 4f
        ldp w8, w9, [x28, #TXM]          // w8 = TXM, w9 = TXP
        udiv w3, w6, w8                  // w3 = which record,
        msub w6, w3, w8, w6              // w6 = how far into it,
        add x0, x28, #OB                 // where it is sealed,
        add x6, x0, x6                   // and where in that we begin
        stp x30, x13, [sp, #-32]!        // (x13 = TXEND)
        stp x4, x6, [sp, #16]
        ldr w2, [x28, #TXL]
        msub w2, w3, w9, w2              // The response's bytes from that record on:
        cmp w2, w9
        csel w2, w2, w9, lo              // a record's worth of them,
        ldr x1, [x28, #TXBLOB]
        madd x1, x3, x9, x1              // which are here;
        add w3, w3, w12                  // the record's number
        add x19, x24, #C_KIV
        mov w4, #23                      // (what it holds: application data)
        bl seal                          // x0 = its end
        bl bdrain                        // (that took long: the card is seen to)
.ifdef TSO
        mov w6, #0xffff                  // (one segment)
.Lfl:                                    // (`sendrun`: a frame of records: w6 says so)
.endif
        ldp x3, x1, [sp, #16]            // the sequence number; from here
        ldp x30, x13, [sp], #32
        sub x2, x0, x1                   // so many bytes go,
        add w10, w3, w2                  // and up to here
        ldrb w5, [x24, #C_FLG]
        mov w4, #0x10
        cmp w10, w13
        b.ne 2f
        mov w4, #0x18                    // (the last of it: push)
        tbz w5, #0, 2f
1:      orr w4, w4, #1                   // Closed: our FIN, which takes a number too
        ldrb w9, [x24, #C_FL2]
        orr w9, w9, #F_FIN
        strb w9, [x24, #C_FL2]
        add w10, w13, #1
2:      ldr w9, [x24, #C_SND]            // C_SND moves on if this is further. (Sequence
        sub w9, w9, w10                  // numbers go round: which of two is further says
        tbz w9, #31, 3f                  // the sign of their difference, not a comparison.)
        str w10, [x24, #C_SND]
3:      ldrb w9, [x25, #P_EV]
        orr w9, w9, #E_SENT
        strb w9, [x25, #P_EV]
.ifndef TSO
        mov w6, #0xffff                  // (one segment)
.endif
        b segack                         // with what we acknowledge (`ackno`)
4:      ldrb w5, [x24, #C_FLG]           // Behind them: nothing but our FIN can go
        mov w3, w13
        mov w2, #0
        mov w4, #0x10
.ifdef TSO
        mov w6, #0xffff
.endif
        tbnz w5, #0, 1b
        ret
.ifdef TSO
        // A frame of records (w6 bytes of them: more than one record; w4 = C_SND, w8 = TXM,
        // w2 = TXP, w13 = TXEND).
        // Where it is built: the next of this processor's BIGS buffers, in a circle (BIGN),
        // once the card has sent what the buffer last held. That it has when it has sent as
        // many frames as had been queued by the time the buffer after this one was given
        // out (which was after this one's frame was queued: BIGQ has that count, and the
        // card sends in the order of the ring): then no more are left with it than were
        // queued since. Until then: wait, tell the card, and let what comes go on to the
        // rings.
        // (The counts are the transmit queue's own, 16 bits of each, read without its lock.
        // The one of frames queued is every processor's to write, under the lock: what we
        // read is our own last write or a later one. The card's only grows: read after
        // that one it says what the card still has of the frames queued by then, or that
        // it is past them (which reads as many: one more look); read before it, should the
        // processor take the two loads the other way round, it says more than the card
        // has, by less than a queue's worth. So the card is never taken to have fewer than
        // it has, and "sent" is never said too early. At worst a buffer that was free
        // 65,536 frames ago waits for the card once more.)
.Lrun:  stp x30, x13, [sp, #-32]!        // (as `sendseg` has them)
        ldr x5, [x28, #VTX]              // the transmit queue: the card's count, and ours
        ldr w7, [x28, #BIGN]             // the buffer (its number << 16),
        add w10, w7, #0x10000
        and w10, w10, #(BIGS - 1) << 16  // and the one after it
        str w10, [x28, #BIGN]
        add x11, x28, #BIGB >> 12, lsl #12
        ldrh w14, [x11, x10]             // BIGQ: so many were queued when that one was given out
        add x11, x11, x7
1:      ldrh w15, [x5, #Q_AVAIL + 2]     // and so many are, as this one is (and while it waits:
        strh w15, [x11]                  // a later count says no less of the one before it)
        ldrh w16, [x5, #Q_USED + 2]      // Frames the card has sent:
        sub w16, w15, w16                // it still has so many,
        sub w15, w15, w14                // and so many were queued since
        and w16, w16, #0xffff
        cmp w16, w15, uxth
        b.ls 2f
        bl txnow
        bl bdrain
        b 1b
2:      ldp w12, w5, [x24, #C_SR]        // w12 = C_SR, w5 = C_RS
        sub w7, w4, w5
        udiv w3, w7, w8                  // The first of them is this record of the response
        ldr x1, [x28, #TXBLOB]           // (we send whole records: C_SND is where one begins),
        madd x1, x3, x2, x1              // its bytes are here,
        add w3, w3, w12                  // and this is its number
        add x0, x11, #BIGP               // Where it goes: behind the place of the headers
        stp x4, x0, [sp, #16]            // (the sequence number, and from where it all goes)
        add x29, x0, x6                  // x29 = where the frame will end
        add x19, x24, #C_KIV
        mov w4, #23
3:      sub x7, x29, x0                  // What is left to fill,
        subs x7, x7, #22                 // of which so many bytes are the response's
        b.mi 4f                          // (nothing: that was the last)
        cmp x7, x2
        csel x2, x7, x2, lo              // a record of it
        bl seal                          // (x0 moves on)
        add x1, x1, x2
        add w3, w3, #1
        bl bdrain                        // (a frame of records takes its time: what comes in
        b 3b                             // meanwhile goes on to the rings)
4:      ldr w6, [x28, #TXM]              // The card cuts it into records again; and that the
        orr w6, w6, #0x10000             // frame is our own, says bit 16 (`tcp_seg`)
        b .Lfl
.endif
