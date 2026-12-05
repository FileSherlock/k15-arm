// seg.s: `respond`, `oohold`, `ooent`, `hsbuf`, `hsnew`, `tcp_send`, `tcp_seg`, `csum` —
// port 80's answer, segments that came early, handshake buffers, and segments of our own
// making (port of ../k15/src/seg.asm: one processor, IPv4, a card that neither cuts frames
// into segments nor sums them).
//
// In this file: x25 = the frame in hand, x24 = the connection's slot; a routine's header
// says what else it takes, gives and clobbers (os.s has what holds where it says nothing).

// respond: what port 80 says to every request (tools/pack.py: the page at /, or where to
// go instead), to x0, which moves on by P80_LEN. Clobbers x15-x17 and the flags; x1-x14
// are kept (`tcp` counts on x1 and x2 around it).
respond:
.if P80_LEN
        site x16, P80_OFF
        li w17, P80_LEN
1:      ldrb w15, [x16], #1
        strb w15, [x0], #1
        subs w17, w17, #1
        b.ne 1b
.endif
        ret

// oohold: keep the segment in hand (x2 bytes at x1, sequence number P_SEQ, FIN or not)
// until what comes before it is here (`tcp`). There are n places for such segments, of
// 2 KiB (a frame is no longer: x2 <= 2032); a client's place is picked by its hash, and
// whatever was there is gone, unless it is an earlier segment of the same client.
// Clobbers x1-x3, x5, x14-x17 and the flags; x0, x4 and x6-x13 are kept (`tcp` counts on
// x0 and x4).
oohold: mov x15, x30
        bl ooent                         // x3 = the place, w16 = the client's word; eq: its own is there
        ldr w17, [x25, #P_SEQ]
        b.ne 1f
        ldr w5, [x3, #OO_SEQ]
        cmp w17, w5
        b.pl 2f                          // (the one kept comes first)
1:      stp w16, w17, [x3, #OO_TAG]      // whose it is, its sequence number,
        ldrb w5, [x25, #P_FL]
        and w5, w5, #1
        stp w2, w5, [x3, #OO_LEN]        // its length, whether it had a FIN,
        mov x14, x0
        add x0, x3, #OO_DATA
        bl copy                          // and what it brought
        mov x0, x14
2:      ret x15

// ooent: x3 = the client's place for a segment kept for later (the client: the word of its
// hash at HKO + 12, which `find` left there); eq if what is there is its own.
// Gives w16 = that word too (`oohold`); clobbers x17; all else is kept.
ooent:  ldr w16, [x28, #HKO + 12]
        ldr w17, [x28, #HSMASK]
        ldr x3, [x28, #OOBASE]
        and w17, w17, w16
        add x3, x3, x17, lsl #11
        ldr w17, [x3, #OO_TAG]
        cmp w17, w16
        ret

// hsbuf: x19 = the handshake buffer of connection x24; cs if it has none (any more), cc if
// that is it. Clobbers x16 and the flags; all else is kept.
hsbuf:  ldrh w19, [x24, #C_HS]
        ldr x16, [x28, #HSP]
        cbz w19, 1f                      // (none: x16 is not 0, and so cs)
        sub w19, w19, #1
        add x19, x16, x19, lsl #HS_SHIFT
        ldr x16, [x19, #HS_OWNER]
        eor x16, x16, x24                // (0: the buffer says so itself)
1:      cmp x16, #1
        ret

// hsnew: x19 = a handshake buffer for connection x24: the next in a circle that is not in
// use, which is to say: whose owner's slot no longer names it (the slot lets go of it when
// the client has the flight, and so does a slot that is given to another connection). If
// 16 in a row are in use, the 16th is taken all the same: its owner's ClientHello, if that
// was arriving in pieces, is then never finished, and its flight can't be sent a second
// time. Clobbers x5-x9, x16, x17 and the flags; x0-x4 are kept (`tcp` counts on them).
// (One processor: all the buffers are its own.)
hsnew:  mov w5, #16
        ldr w6, [x28, #HSMASK]
        ldr x7, [x28, #HSP]
        ldr w8, [x28, #HSNEXT]
1:      and w9, w8, w6                   // the next one,
        add w8, w8, #1
        add x19, x7, x9, lsl #HS_SHIFT
        add w9, w9, #1                   // as C_HS calls it
        ldr x16, [x19, #HS_OWNER]
        cbz x16, 2f
        ldrh w17, [x16, #C_HS]
        ldr w16, [x16, #C_IP]
        cmp w17, w9                      // its owner's slot names another by now, or is free
        ccmp w16, #0, #4, eq             // (eq either way)?
        b.eq 2f
        subs w5, w5, #1
        b.ne 1b
2:      str w8, [x28, #HSNEXT]
        stp x24, xzr, [x19, #HS_OWNER]   // ours from here on, with no flight yet (HS_FLEN)
        strh w9, [x24, #C_HS]
        ret

// tcp_send: x2 bytes at x1 to the client of connection x24, in segments, from our sequence
// number w3; flags w4 on the last. If it takes several segments, none of them acknowledges
// the last byte the client sent: the client then keeps sending that byte until it has all
// of the answer, whichever part gets lost, and it is acknowledged when its ack says so
// (F_DEFER, in `tcp`). Not when we close: then there is no later.
// (The last byte the client sent, not what this packet brought: an answer that goes out
// again because of a duplicate ack is sent for a packet that brought nothing, and its
// segments would acknowledge everything; if the one that fills the hole is lost again, and
// the client's next duplicate ack too, nobody has anything left to send.)
// Clobbers x0-x17 and the flags.
tcp_send:
        ldrb w5, [x24, #C_FLG]
        ubfx w6, w5, #2, #2
        add x7, x27, #MSSTAB - robase
        ldrh w6, [x7, x6, lsl #1]        // w6 = a segment's bytes (the client's choice)
        cmp w2, w6
        cset w8, hi
        bic w8, w8, w4                   // 1: several segments, and no FIN on the last
        tbnz w4, #0, 1f
        cbz w2, 2f                       // (an ack and nothing else says what acks say now)
1:      bfi w5, w8, #F_DEFER_BIT, #1
        strb w5, [x24, #C_FLG]
2:      ldr w0, [x24, #C_NXT]            // what they acknowledge (`ackno`)
        ubfx w7, w5, #F_DEFER_BIT, #1
        sub w0, w0, w7
        b 0f

// tcp_seg: send one segment to the sender of the frame in FR: x2 bytes at x1 (65535 at
// most), flags w4, sequence number w3, ack w0. Clobbers x0-x17 and the flags.
// With `tcp_send`: x20 = what is left to send, w21 = so many bytes, x22 = from this number
// | the ack, x23 = the last segment's flags | a segment's bytes; x19 = the frame.
tcp_seg:
        mov w6, #0xffff                  // (all of it in one segment)
0:      stp x19, x30, [sp, #-48]!
        stp x20, x21, [sp, #16]
        stp x22, x23, [sp, #32]
        mov x20, x1
        mov w21, w2
        lsl x22, x3, #32
        bfxil x22, x0, #0, #32
        orr x23, x6, x4, lsl #32
1:      bl txbuf                         // x19 = a frame; and the ring is ours until `txgo`
        mov x0, x19
        bl ethhdr                        // to the sender's card, from ours
        cmp w21, w23
        csel w7, w21, w23, ls            // x7 = this segment's bytes,
        mov w4, #0x10
        lsr x8, x23, #32
        csel w4, w8, w4, ls              // w4 = its flags: an ack, before the last
        movz w6, #0x0008                 // IPv4, a header of 20 bytes, nothing special,
        movk w6, #0x0045, lsl #16
        add w8, w7, #40
        rev16 w8, w8                     // so many bytes with the headers, no id
        stp w6, w8, [x0], #8
        movz w6, #0x0040                 // never to be fragmented; and where TTL and protocol
        movk w6, #0xf1bf, lsl #16        // go, until the TCP checksum is made: what makes the
        stp w6, wzr, [x0]                // ten bytes from the length on count as a pseudo
                                         // header's protocol and TCP length (-0x400e: less the
                                         // IP header's 20, plus 6, less this word's 0x4000)
        ldr x6, [x25, #P_IP]             // The addresses: from ours, which is where the frame
        ror x6, x6, #32                  // in hand was sent to, to the client's;
        str x6, [x19, #26]
        ldr w6, [x25, #P_PORTS]          // and the ports, which follow them there, likewise
        ror w6, w6, #16
        str w6, [x19, #34]
        rev x6, x22
        str x6, [x19, #38]               // sequence number, ack
        mov w6, #0xffff0050              // a header of 20 bytes; window: we take whatever
        bfi w6, w4, #8, #8               // comes, at once; the flags
        tbz w4, #1, 2f
        add w6, w6, w7, lsl #2           // (a SYN's "payload" is its options: so much longer its header)
2:      str x6, [x19, #46]               // (and checksum 0 for now, nothing urgent)
        add x0, x19, #54
        mov x1, x20
        mov x2, x7
        bl copy
        add x1, x19, #16
        add x2, x7, #38
        bl csum                          // (keeps x7)
        strh w4, [x19, #50]
        mov w6, #0x0640
        strh w6, [x19, #22]              // TTL 64, TCP (and checksum 0)
        add x1, x19, #14
        mov x2, #20
        bl csum
        strh w4, [x19, #24]
        add x2, x7, #54
        bl txgo
        add x20, x20, w23, uxtw          // The next segment, if this was not all:
        add x22, x22, x23, lsl #32
        subs w21, w21, w23
        b.hi 1b
        ldp x20, x21, [sp, #16]
        ldp x22, x23, [sp, #32]
        ldp x19, x30, [sp], #48
        ret

// csum: w4 = the Internet checksum of the x2 bytes at x1, as it lies in memory (0: what
// was summed had its checksum in it, and that was right), 16 bits and no more.
// Eight bytes at a time; x2 may be odd, or 0: no byte behind them counts, though up to
// eight are read. Clobbers x3-x6, v0 and the flags; x1, x2 and x7 up are kept.
csum:   lsl x5, x2, #3                   // (8 x the bytes that do not fill eight: what a shift takes of it)
        mov x6, #-1
        lsl x6, x6, x5
        bic x5, x2, #7
        ldr x3, [x1, x5]                 // Those bytes first, without what is behind them
        bics x4, x3, x6                  // (and no carry yet);
        cbz x5, 2f
1:      sub x5, x5, #8                   // then eight at a time, from the last down, the
        ldr x3, [x1, x5]                 // carry going round with them
        adcs x4, x4, x3
        cbnz x5, 1b
2:      adc x4, x4, xzr                  // (never carries: the sum was not all ones)
        fmov d0, x4
        uaddlv s0, v0.4h                 // Its four words added up: 18 bits; the two of that:
        uaddlv s0, v0.4h                 // 17; and of that: 16, with every carry in
        uaddlv s0, v0.4h
        mvn v0.8b, v0.8b
        umov w4, v0.h[0]
        ret
