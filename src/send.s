// send.s: `sm`, `ackno`, `geom`, `sendseg`, `sendrun` — the segments of the response a
// connection is in the middle of (port of ../k15/src/send.asm, for a card that does not cut
// frames into segments: a frame of ours is one segment, and one record).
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
// Gives x9 = the response table, w8 = TXN, w13 = TXEND (`record`); clobbers x10, x11 and
// x14-x17 too, and nothing else.
geom:   ldrb w10, [x24, #C_FLG]
        ubfx w10, w10, #2, #2
        add x11, x27, #MSSTAB - robase
        ldrh w10, [x11, x10, lsl #1]     // w10 = TXM,
        sub w11, w10, #22                // w11 = TXP: without a record's header, the byte that
        stp w10, w11, [x28, #TXM]        // says what it holds, and its tag
        ldrh w8, [x24, #C_AS]
        site x9, AT_OFF
        ubfiz x14, x8, #4, #15
        add x14, x9, x14                 // its entry: where it is, its length, its head's length
        ldp w15, w16, [x14]
        tbz w8, #15, 1f
        ldr w16, [x14, #8]               // (only the head)
1:      add x15, x9, x15
        addc x15, x15, -AT_OFF
        str x15, [x28, #TXBLOB]
        add w8, w16, w11
        sub w8, w8, #1
        udiv w8, w8, w11                 // so many records,
        stp w16, w8, [x28, #TXL]
        mov w13, #22
        madd w13, w8, w13, w16           // and with what they add, so many bytes on the wire
        ldr w14, [x24, #C_RS]
        add w13, w13, w14
        str w13, [x28, #TXEND]
        ret

// sendseg: the segment of the response in hand (`geom`) that begins with sequence number w4
// goes out: the record that byte is in, sealed at OB, from that byte on; behind the
// response's last byte: our FIN, if the connection is closed, and nothing if it is not.
// C_SND moves on if this is further than we had sent; E_SENT says that something went.
// A record is made from the site's bytes and the connection's key alone, and has the number
// its place in the response gives it: the same record every time it is sent.
// sendrun: more of the response goes out, from w4 = C_SND on: the same (the card does not
// cut frames for us; `tcp` has seen that the client takes the next record).
// Clobbers x0-x17, x19 and the flags.
sendseg:
sendrun:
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
        mov w6, #0xffff                  // (one segment)
        b segack                         // with what we acknowledge (`ackno`)
4:      ldrb w5, [x24, #C_FLG]           // Behind them: nothing but our FIN can go
        mov w3, w13
        mov w2, #0
        mov w4, #0x10
        tbnz w5, #0, 1b
        ret
