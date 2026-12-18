// seg.s: `respond`, `oohold`, `ooent`, `hsbuf`, `hsnew`, `tcp_send`, `tcp_seg`, `csum` —
// port 80's answer, segments that came early, handshake buffers, and segments of our own
// making (port of ../k15/src/seg.asm: IPv4 and, in an image built for it, IPv6; a card
// that neither cuts frames into segments nor sums them, or one that does: TSO in os.s).
//
// In this file: x25 = the frame in hand, x24 = the connection's slot; a routine's header
// says what else it takes, gives and clobbers (os.s has what holds where it says nothing).

// respond: what port 80 says to every request (tools/pack.py: the page at /, or where to
// go instead: the descriptor's P80_OFF, P80_LEN, never 0), to x0, which moves on by
// P80_LEN. Clobbers x15-x17 and the flags; x1-x14 are kept (`tcp` counts on x1 and x2
// around it).
// make MON=1: the answer ends with a line of zeros (k15's tools/pack.py; mkimage.py sees
// that it does, in an image for such a system), and over the last 8 MONW of them, in front
// of the line's end, go the numbers at MONV as they are, in hex (os.s; `mon` makes them).
// They are the same for everyone who asks, and nothing of them is a client's or a secret.
// An answer sent again may say other numbers than the first time: port 80's bytes are
// sealed by nothing.
respond:
        site x16
        ldr w17, [x27, #DESC - robase + D_P80_OFF]
        add x16, x16, x17
        ldr w17, [x27, #DESC - robase + D_P80_LEN]
1:      ldrb w15, [x16], #1
        strb w15, [x0], #1
        subs w17, w17, #1
        b.ne 1b
.ifdef MON
        add x16, x26, #MONV + 4 * MONW   // from the last number's last digit backwards
        sub x0, x0, #1
2:      ldr w17, [x16, #-4]!
        orr x17, x17, #1 << 32           // (a bit above its eight digits: 1 is left when they are done)
3:      and w15, w17, #15
        cmp w15, #10
        add w15, w15, #'0'
        b.lo 4f
        add w15, w15, #'a' - '0' - 10
4:      strb w15, [x0, #-1]!
        lsr x17, x17, #4
        cmp x17, #1
        b.ne 3b
        add x15, x26, #MONV
        cmp x16, x15
        b.ne 2b
        add x0, x0, #8 * MONW + 1
.endif
        ret

// oohold: keep the segment in hand (x2 bytes at x1, sequence number P_SEQ, FIN or not)
// until what comes before it is here (`tcp`). There are n places for such segments, of
// 2 KiB (a frame is no longer: x2 <= 2032); a client's place is picked by its hash, and
// whatever was there is gone, unless it is an earlier segment of the same client.
// Clobbers x0-x3, x5, x15-x17 and the flags; x4 and x6-x14 are kept (`tcp` counts on w9).
oohold: mov x15, x30
        bl ooent                         // x3 = the place, w16 = the client's word; eq: its own is there
        mov x30, x15
        ldr w17, [x25, #P_SEQ]
        ldr w5, [x3, #OO_SEQ]
        ccmp w17, w5, #8, eq
        b.pl 9f                          // (its own, and the one kept comes first)
        stp w16, w17, [x3, #OO_TAG]      // whose it is, its sequence number,
        ldrb w5, [x25, #P_FL]
        and w5, w5, #1
        stp w2, w5, [x3, #OO_LEN]        // its length, whether it had a FIN,
        add x0, x3, #OO_DATA
        b copy                           // and what it brought

// ooent: x3 = the client's place for a segment kept for later (the client: the word of its
// hash at HKO + 12, which `find` left there); eq if what is there is its own.
// (That word's low bits are the processor the client's frames go to, `rput`: a place is
// one processor's, and nobody else reads or writes it.)
// Gives w16 = that word too (`oohold`); clobbers x17; all else is kept.
ooent:  ldr w16, [x28, #HKO + 12]
        ldr w17, [x28, #HSMASK]
        ldr x3, [x28, #OOBASE]
        and w17, w17, w16
        add x3, x3, x17, lsl #11
        ldr w17, [x3, #OO_TAG]
        cmp w17, w16
9:      ret

// hsbuf: x19 = the handshake buffer of connection x24; cs if it has none (any more), cc if
// that is it. Clobbers x16 and the flags; all else is kept.
hsbuf:  ldrh w19, [x24, #C_HS]
        ldrb w16, [x27, #DESC - robase + D_HS_SHIFT]
        subs w19, w19, #1                // (none: lo, and x16 below is not 0, and so cs)
        lsl x19, x19, x16
        ldr x16, [x28, #HSP]
        b.lo 1f
        add x19, x16, x19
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
// Each processor has the buffers of its number: HSNEXT starts as CPUN (`apgo`) and moves
// on by the processors that take frames. So nobody else writes what is ours; but the slot
// a buffer names may have gone to another processor's connection. Of that we read two
// fields, each in one load, and whatever is seen of them: such a slot never names a buffer
// of ours again (its C_HS is 0, then one of its processor's), and until that shows, the
// buffer counts as in use.
hsnew:  mov w5, #16
        ldr w6, [x28, #HSMASK]
        ldr x7, [x28, #HSP]
        ldr w8, [x28, #HSNEXT]
1:      and w9, w8, w6                   // the next one,
        ldr w17, [x26, #NCPUA]           // (and then the next of ours: so many take frames)
        add w8, w8, w17
        ldrb w19, [x27, #DESC - robase + D_HS_SHIFT]
        lsl x19, x9, x19
        add x19, x7, x19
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
// number w3; flags w4 on the last (as `tcp_seg`). If it takes several segments, none of them acknowledges
// the last byte the client sent: the client then keeps sending that byte until it has all
// of the answer, whichever part gets lost, and it is acknowledged when its ack says so
// (F_DEFER, in `tcp`). Not when we close: then there is no later.
// (The last byte the client sent, not what this packet brought: an answer that goes out
// again because of a duplicate ack is sent for a packet that brought nothing, and its
// segments would acknowledge everything; if the one that fills the hole is lost again, and
// the client's next duplicate ack too, nobody has anything left to send.)
// Clobbers x0-x17, x19, v0 and the flags.
tcp_send:
        ldrb w5, [x24, #C_FLG]
        ubfx w6, w5, #2, #2
        add x7, x27, #MSSTAB - robase
        ldrh w6, [x7, x6, lsl #1]        // w6 = a segment's bytes (the client's choice)
        cmp w2, w6
        cset w8, hi
        bic w8, w8, w4                   // 1: several segments, and no FIN on the last
        tbnz w4, #0, 1f
        cbz w2, segack                   // (an ack and nothing else says what acks say now)
1:      bfi w5, w8, #F_DEFER_BIT, #1
        strb w5, [x24, #C_FLG]
// segack: tcp_seg with w0 = what we acknowledge (`ackno`); w6 = a segment's bytes (`sendseg`
// too).
// (TSO, `sendrun`: bit 16 of w6 set: the x2 bytes at x1 are more than a segment, and lie in
// a frame of the caller's own, 74 bytes or more from its start: they stay there, the
// headers go in front of them, and the card cuts them into segments of w6's low 16 bits
// and sums each: .Lbig.)
segack: mov x15, x30
        bl ackno
        b 0f

// tcp_seg: send one segment to the sender of the frame in FR: x2 bytes at x1 (65535 at
// most), flags w4, sequence number w3, ack x0 (its upper half 0: every caller makes w0 by a
// 32-bit write). Clobbers x0-x17, x19, v0 and the flags.
// (Fewer than eight bytes: as many in front of x1 are read too; none if x2 = 0.)
// With `tcp_send`: x13 = what is left to send, w2 = so many bytes (w14 while a segment is
// made: so many behind it), x3 = from this number | the ack, x10 = the last segment's header
// word of flags | a segment's bytes, x15 = where it returns to (the card's `txbuf` and
// `txgo` keep x0-x15); x19 = the frame. The checksums are summed as the header is
// made, and the bytes as they are copied: nothing is read back from the frame (which is
// the card's memory on virtio; on the Pi our own, from where `txgo` copies it: genet.s).
tcp_seg:
        mov w6, #0xffff                  // (all of it in one segment)
        mov x15, x30
0:      mov x13, x1
        orr x3, x0, x3, lsl #32
        mov w12, #0xffff0050             // The last one's TCP header from its 13th byte: a
        bfi w12, w4, #8, #8              // header of 20 bytes; the flags; window: we take
        tbz w4, #1, 5f                   // whatever comes, at once; checksum 0 for now,
        add w12, w12, w2, lsl #2         // nothing urgent. (A SYN's "payload" is its options:
5:      orr x10, x6, x12, lsl #32        // so much longer its header.)
1:      bl txbuf                         // x19 = a frame (virtio's: and the ring is ours until `txgo`)
.ifdef TSO
.ifdef OURIP6
        ldrb w5, [x25, #12]              // (bit 7: the frame in hand came over IPv6)
.endif
        tbz w10, #16, 7f                 // The bytes lie in a frame of the caller's own: that is
        sub x19, x13, #54                // the frame, from where its headers begin: 54 bytes in
.ifdef OURIP6
        tbz w5, #7, 7f                   // front of them, or 74
        sub x19, x19, #20
.endif
7:
.endif
        mov x0, x19
        bl ethhdr                        // to the sender's card, from ours
        subs w14, w2, w10                // (w14 > 0: what is left for the segments after it)
        csel w7, w2, w10, ls             // x7 = this segment's bytes,
        lsr x16, x10, #32
        mov w4, #0xffff1050
        csel w12, w16, w4, ls            // w12 = that word of its header: an ack, before the last
.ifdef OURIP6
.ifdef TSO
        tbnz w5, #7, .Lseg6              // (over IPv6: its headers, and back at 6 below)
.else
        ldrb w4, [x25, #12]              // (the frame in hand came over IPv6, and so the answer
        tbnz w4, #7, .Lseg6              // goes: its headers, and back at 6 below)
.endif
.endif
        ldp w6, w9, [x27, #IPH - robase] // IPv4, a header of 20 bytes, nothing special (w9: below),
        add w8, w7, #40
        rev16 w8, w8                     // so many bytes with the headers, no id
        stp w6, w8, [x0], #8
        ldr x6, [x25, #P_IP]             // (the addresses, as the client has them: the same sum)
        add w8, w8, #0x6c5               // (and what the header has besides)
        adds x4, x6, x8
        bl csumf                         // w4 = the IP header's checksum
        stp w9, w4, [x0]                 // never to be fragmented, TTL 64, TCP (IPH's second word)
        ror x9, x6, #32                  // The addresses: from ours, which is where the frame
        str x9, [x19, #26]               // in hand was sent to, to the client's
        add w9, w7, #26                  // TCP's checksum (all from here on): the pseudo header
        adds x4, x6, x9, lsl #8          // (protocol 6, TCP's length: << 8 turns a sum's bytes)
6:      ldr w6, [x25, #P_PORTS]          // and the ports, which follow the addresses there,
.ifdef TSO
        ror w9, w6, #16                  // likewise. (The same as below, the sums last: where
        stur w9, [x0, #14]               // the card makes them, .Lbig, the sum so far is ours
        rev x11, x3                      // to make. x0: the frame + 20; over IPv6 + 40.)
        add x0, x0, #34
        tbnz w10, #16, .Lbig
        adcs x4, x4, x6
        adcs x4, x4, x11                 // sequence number, ack
        adcs x4, x4, x12                 // and the rest
.else
        adcs x4, x4, x6                  // likewise
        ror w6, w6, #16
.ifdef OURIP6
        stur w6, [x0, #14]               // (x0: the frame + 20; over IPv6, whose header has 20
.else                                    // bytes more, + 40: from there on all lies as ever)
        str w6, [x19, #34]
.endif
        rev x11, x3                      // sequence number, ack
        adcs x4, x4, x11
        adcs x4, x4, x12                 // and the rest
.ifdef OURIP6
        add x0, x0, #34
.else
        add x0, x19, #54
.endif
.endif
        cbz w7, 4f                       // What it brings, copied and summed eight bytes at a
        sub x5, x7, #8                   // time: the last eight (if there are fewer: as many in
        ldr x16, [x13, x5]               // front of them too, read, and written over the
        str x16, [x0, x5]                // header, which is written later),
        neg x6, x7, lsl #3
        lsr x16, x16, x6                 // of which those from the last multiple of 8 on count;
        adcs x4, x4, x16
        sub x5, x7, #1
        and x5, x5, #-8
        cbz x5, 4f
3:      sub x5, x5, #8                   // then the eight before them, down to the first
        ldr x16, [x13, x5]
        str x16, [x0, x5]
        adcs x4, x4, x16
        cbnz x5, 3b
4:      bl csumf
8:      orr x12, x12, x4, lsl #32
        stp x11, x12, [x0, #-16]
.ifdef OURIP6
        sub x2, x0, x19                  // (54 or 74 bytes of headers)
        add x2, x2, x7
.else
        add x2, x7, #54
.endif
        bl txgo
        add x13, x13, w10, uxtw          // The next segment, if this was not all:
        add x3, x3, x10, lsl #32
        subs w2, w14, #0
        b.gt 1b
.ifdef TSO
        mov x30, x15                     // (A frame for the card to cut, .Lbig, of which w10
        tbnz w10, #17, txkick            // says where its sum begins, 34 or 54 << 16: the card
        ret                              // is told at once. Any other: w10 is 0x1ffff at most.)
.else
        ret x15
.endif
.ifdef TSO
        // A frame for the card to cut up (the caller's own: its bytes are where they are).
        // The 12 bytes in front of it say so: its sums are to be made (1); it is TCP over
        // IPv4 (1) or IPv6 (4), behind 54 or 74 bytes of headers; a segment has so many
        // bytes (w10: a record's); a sum covers what follows the headers of Ethernet and
        // IP, and goes 16 bytes behind where that begins. Where the sum goes we put what
        // is ours to add: the pseudo header's, as it is. The card gives each segment these
        // headers, the flags to the last, and is told at once (8, and what follows it):
        // there is a round trip's worth in such a frame. (x0 = the frame's bytes.)
.Lbig:  bl csumf
        eor w4, w4, #0xffff
        movz w5, #0x0101
.ifdef OURIP6
        sub x6, x0, x19                  // (54 or 74)
        bfi w5, w6, #16, #16
        tbz w6, #3, 1f
        add w5, w5, #0x300
1:      sub w6, w6, #20
        bfi w10, w6, #16, #16
.else
        movk w5, #54, lsl #16
        movk w10, #34, lsl #16
.endif
        stp w5, w10, [x19, #-12]
        mov w5, #16
        stur w5, [x19, #-4]
        b 8b                             // (the rest is a segment's)
.endif
.ifdef OURIP6
        // The same over IPv6 (the frame in hand came that way: `tcp6`). The header is 40
        // bytes: IPv6, so many bytes behind it, TCP, 64 routers at most, from our address,
        // to the client's (which the frame in hand has in three pieces). TCP's sum covers
        // the addresses, the length, "TCP", and the segment. (x0 = the frame + 12, w7 =
        // the segment's bytes, w12 = its header's word with the flags.)
        // IP6S (the descriptor's): 16 bits that are to that sum what our address and 20 + 6,
        // << 8, are.
.Lseg6: add w8, w7, #20
        mov w6, #0x4006
        bl hdr6                          // (x8, x9 = our address)
        ldur x6, [x25, #14]              // (bytes 14 to 25 of the frame in hand,
        ldur w4, [x25, #22]
        ldur w16, [x25, #30]             // and 30 to 33)
        orr x4, x4, x16, lsl #32
        str x6, [x0], #2                 // (x0 = the frame + 40)
        stur x4, [x0, #6]
        ldrh w16, [x27, #DESC - robase + D_IP6S] // the sum: the length and "TCP" (6), as over
        add x16, x16, x7, lsl #8         // IPv4, and the addresses (IP6S: what is known of that
        adds x4, x4, x16                 // when the image is made)
        adcs x4, x4, x6
        tbz w12, #9, 6b                  // (a SYN-ACK says what a segment may hold: over IPv6
        sub x13, x13, #8                 // that is 20 bytes less, 1440: SYNOP6, in front of
        b 6b                             // SYNOPT)
.endif

// csum: w4 = the Internet checksum of the x2 bytes at x1, as it lies in memory (0: what
// was summed had its checksum in it, and that was right), 16 bits and no more.
// Eight bytes at a time; x2 may be odd, or 0: no byte behind them counts, though up to
// eight are read. Clobbers x3-x6, v0 and the flags; x0-x2 and x7 up are kept.
// csumf: the same of x4 and the carry (a sum of eight-byte pieces, as `tcp_seg` makes it).
// Clobbers x4, v0 and the flags, and nothing else.
csum:   lsl x5, x2, #3                   // (8 x the bytes that do not fill eight: what a shift takes of it)
        mov x6, #-1
        lsl x6, x6, x5
        bic x5, x2, #7
        ldr x3, [x1, x5]                 // Those bytes first, without what is behind them
        bics x4, x3, x6                  // (and no carry yet);
        cbz x5, csumf
1:      sub x5, x5, #8                   // then eight at a time, from the last down, the
        ldr x3, [x1, x5]                 // carry going round with them
        adcs x4, x4, x3
        cbnz x5, 1b
csumf:  adc x4, x4, xzr                  // (never carries: the sum was not all ones)
        fmov d0, x4
        uaddlv s0, v0.4h                 // Its four words added up: 18 bits; the two of that:
        uaddlv s0, v0.4h                 // 17; and of that: 16, with every carry in
        uaddlv s0, v0.4h
        mvn v0.8b, v0.8b
        umov w4, v0.h[0]
        ret
