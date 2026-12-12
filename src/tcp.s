// tcp.s: `tcp`, what a frame that came is and does (port of ../k15/src/tcp.asm): ARP, the
// IPv4 dispatch, SYN cookies, the TCP state machine, and how a response is sent and sent
// again (`.Ltx`). Our address is the one the image is built with (OURIP), or the one a
// DHCP server gave us (MYIP: what is UDP for us goes to `dhcp`). IPv6, in an image built
// with an address for it (OURIP6), comes in at `.Larp`: `tcp6` (ip6.s). (A slot that
// changes hands between processors: `.Lmake`; conn.s.)
//
// tcp: handle the frame in FR (x25; RXLEN bytes: the dword in front of it, P_LEN, wherever
// x25 is). FR stays as it came, except that its sequence number and ack are turned into
// host order (P_SEQ, P_ACK) and the IP header's end becomes TCP's pseudo header; what we
// send is built where the card says (`txbuf`: `tcp_seg`).
// Keeps x19-x23 (`ecin`), clobbers the rest of what is scratch.
//
// Each connection knows the next byte it expects from the client (C_NXT), our next byte
// (C_SND) and the client's last ack (C_ACK). What we have sent is never stored, except the
// handshake flight: everything else is made again from what never changes. On port 443
// that is the response in hand, a stretch of the image, sealed a record to a segment
// (`.Ltx` has how it is sent and sent again). On port 80 it is one response for every
// request, and with the flight it goes the old way: anything the client turns out not to
// have is built again from the byte its ack names and sent at once (`.Lresend`), and two
// things tell us that a packet of ours was lost:
//   - the client sends old data again, with an ack below C_SND: its request is not
//     acknowledged because the answer, which carries our ack, did not arrive;
//   - the client repeats an ack below C_SND without data: it got something after a hole.
// So that the first always works, an answer of several segments does not acknowledge the
// client's data (`tcp_send`): that happens when the client's ack says it has all of it.
//
// Connections live in two hashed tables (`find`): one for port 443, one with small slots
// for port 80, which has no TLS and no files (a request ends with an empty line and gets
// the one response). A SYN gets a SYN-ACK and no slot (`.Lsyn`); the first packet that
// acknowledges it makes the connection. A segment that comes before its predecessor is
// kept (`oohold`).
//
// Inside, across the calls (whose routines keep x19-x23 and no more, unless they say so:
// `tcp_seg`, `tcp_send`, `sendseg` and `sendrun` change x19):
//   x21 = the segment's data, w22 = how many bytes of it (x86: esi, ecx); bit 32 of x22:
//         the frame's FIN, until w22 changes (`cbz x22`: neither data nor a FIN)
//   w23 = the TCP flags as they came (dl); from `.Lnew` on, x23 = the end of our answer
//         in OB (edi)
//   w19 = the frame's sequence number, until x19 is a handshake buffer (`hsbuf`, `hsnew`:
//         ebx; port 443 only); for ARP, the frame to send (`txbuf`)
//   w20 = the frame's ack; bit 32 of x20: set on port 443, clear on port 80
//   w8  = what `.Lest` found (edx, edi): where `ackno`, `ckx` and `sm` leave it (before,
//         up to `.Lnsyn`, the C flag says whether the frame has no connection: eax);
//         w9 = what `sm` said at `.Lak`, where `oohold`, `ooent` and `respond` leave it
// From `.Ltx` on, which needs none of that: w20 = C_FLG, w23 = TXM; from `.Lpump`, w21 =
// TXEND and w22 = TXLIM (`sendrun` and `sendseg` change neither), and w19 = C_ACK until
// the first segment goes.
// (`tcp_tx` and `tcp_reset` come without the first three, and use none of them.)
// Every way out is `ecout` (curves.s), which undoes `ecin`: a routine called last is
// called, and then that.
//
// tcp_sums: the same for a frame whose checksum has been found right (x2 = its TCP
// header and data's length; P_SEQ and P_ACK as they came): `tidle`'s SYNs go this way.
// tcp_tx: connection x24, whose frame (or the timer's copy of it: `tqrun`) is in FR, gets
// what P_EV says and what its client takes now of the response in hand.
// tcp_reset: connection x24 can't go on: its client is told so, and it is forgotten.
// All three: as `tcp` (called; `tqrun` ends by `tcp_reset`).
.if P_ACK - P_SEQ != 4 || P_EV - P_MORE != 1 || C_SND - C_NXT != 4 || C_ACK - C_SND != 4
  .error "tcp.s reads and writes these in pairs"
.endif
.if OB & 0x3ffff || OB + OBMAX > CPUBSS
  .error "tcp.s (.Lhb, .Lpwait) finds the answer's length in the low 18 bits of its end"
.endif
tcp_reset:
        adr x17, .Lreset
        b 1f
tcp_tx: adr x17, .Ltx
        b 1f
tcp_sums:
        adr x17, .Lsums
1:      mov x16, x30
        bl ecin                          // (x19-x23 kept; ours to use from here on)
        br x17
tcp:    mov x16, x30
        bl ecin
.ifdef OURIP
        ldr w17, [x27, #DESC - robase + D_OURIP] // (our address: the descriptor's)
.else
        ldr w17, [x26, #MYIP]            // (or the one we were given; 0: none yet)
.endif
        ldrh w0, [x25, #12]              // w0 = the frame's type, and behind it what IPv4 has
        ldrh w1, [x25, #20]              // as its fragment's place and ARP as its operation
        orr w0, w0, w1, lsl #16
        ldur w2, [x25, #P_LEN]
        and w3, w0, #0xff3fffff          // IPv4, no options, not a fragment, TCP, to us, all of
.ifdef OURIP
        ldrb w1, [x25, #14]              // it in this frame, the TCP checksum right: nothing
        cmp w1, #0x45                    // else gets any further. (The IP header has a checksum
        ldrb w1, [x25, #23]              // of its own, but what we use of it is fixed here or
        ccmp w1, #6, #0, eq              // goes into TCP's.) (IPv4 first: nearly every frame
.else                                    // (The same, the two bytes kept: w5 for `.Larp`, w7
        ldrb w5, [x25, #14]              // also for what follows `csum`; and while we have no
        ldrb w7, [x25, #23]              // address, nothing is to us.)
        cmp w5, #0x45
        ccmp w17, #0, #4, eq
        ccmp w7, #6, #0, ne
.endif
        ccmp w3, #8, #0, eq              // is; else `.Larp`.)
        ldur w1, [x25, #30]
        ccmp w1, w17, #0, eq
        b.ne .Larp
.Lall:  ldrh w22, [x25, #16]
        rev16 w22, w22                   // IP's total length
        add w1, w22, #14
        sub w22, w22, #20                // TCP's length: its header's 20 bytes at least (asked
        cmp w1, w2                       // signed, with our header taken off: a total of less
        ccmp w22, #20, #8, ls            // than 20 would pass as 4 GiB)
        b.lt ecout
        strb wzr, [x25, #22]             // the pseudo header, in place: 0, protocol, TCP
        rev16 w0, w22                    // length, addresses
        strh w0, [x25, #24]
        add x1, x25, #22
        add w2, w22, #12
        bl csum                          // w4 = the sum of x2 bytes at x1 (odd or not): 0, if
.ifndef OURIP
        tbnz w7, #0, dhcp                // (UDP, which `.Larp` sent here: `dhcp`)
.endif
        cbnz w4, ecout                   // the segment's checksum is right
.Lsum6: mov w2, w22                      // (`tcp6` comes here: w22 = TCP's length there too)
.Lsums: ldrh w3, [x25, #36]              // (x2 = TCP's length.) Our port:
        mov w1, #0xbb01
        cmp w3, #0x5, lsl #12            // 80,
        ccmp w3, w1, #4, ne              // or 443: the same with TLS;
        ldur w1, [x25, #P_IP]
        ccmp w1, #0, #4, eq              // and no client is 0.0.0.0 (that marks a free slot)
        b.eq ecout
        ldrb w0, [x25, #46]
        lsr w0, w0, #4                   // TCP's header: five words at least,
        subs w22, w2, w0, lsl #2         // and behind them so many bytes of data,
        ccmp w0, #5, #0, hs
        b.lo ecout
        add x21, x25, x0, lsl #2
        add x21, x21, #34                // which begin here
        ldur x0, [x25, #P_SEQ]
        rev32 x19, x0                    // the sequence number and the ack: in host order
        stur x19, [x25, #P_SEQ]          // from here on; w19 = the one, w20 = the other, and
        extr x20, x3, x19, #32           // behind that our port (bit 32: 443)
        bl clock
        strh wzr, [x25, #P_MORE]         // (P_EV, and the byte in front of it)
        ldrb w23, [x25, #P_FL]
        bfi x22, x23, #32, #1
        bl find                          // x24 = the connection's slot; or, if it has none:
        b.cs .Lslot                      // cs and x24 = a slot for a new one (0: no room).
        bl hold                          // Its slot, which is in use from here on (`hold`:
        b.ne ecout                       // unless it is another's by now; and cc)
.Lslot: tbz w23, #2, .Lnrst              // (cs: the frame has no connection, up to `.Lnsyn`)
        b.cs ecout                       // RST: if it is where our acks have said its connection
        bl ackno                         // is (`ackno`: one number, and the one a host has that
        cmp w0, w19                      // knows no more of the connection than our segments),
        b.ne ecout                       // that was the connection
.Lfree: stlr wzr, [x24]                  // (C_IP. `stlr`: see `.Lmake`)
        b ecout

.Lnrst: tbz w23, #1, .Lnsyn
        tbnz w23, #4, ecout
        // SYN. It gets a SYN-ACK and no slot: the slot is made when an ack shows that the
        // client received it (`.Lmiss`), so only clients that really are at their address can
        // take up slots. For that our initial sequence number is a "cookie", made of W, a
        // keyed hash of the client's address and ports (`prf`):
        //   bits 14-31: W xor the low bits of the client's initial sequence number, so that
        //               the packet that follows the SYN-ACK is recognised as the first;
        //   bits 6-13:  W (HINT): tells a packet that acknowledges a SYN-ACK of ours, first
        //               or not, from one of a connection we don't know;
        //   bits 2-5:   by how many bits the client shifts its window (window scaling:
        //               what its SYN said, 14 at most; 0: it does not);
        //   bits 0-1:   which of four segment sizes the client takes (MSSTAB).
        b.cs 1f
        ldrb w0, [x24, #C_FLG]           // (for a connection we have: its client may be
        orr w0, w0, #F_SYN               // starting over, see `.Lodd`)
        strb w0, [x24, #C_FLG]
1:      cbz x24, .Ldeny                  // (no room where a new one would go: say so now)
.Lsyn:  add x1, x25, #54                 // its options (they end where what it carries begins:
        mov w22, #536                    // x21): how much the client takes in one segment (536:
        mov w23, #0                      // what one that doesn't say must take), and whether it
        sub x2, x21, x1                  // scales its window (x2: so many bytes are left)
.Lopt:  ldrh w4, [x1]                    // an option's kind, and its length (with one byte left,
        lsr w0, w4, #8                   // or none: bytes of FR behind the options, which count
        ands w5, w4, #0xff               // for nothing: only padding fits in what is left)
        b.eq .Loptd                      // end of options
        cmp w5, #1                       // padding: a byte. Any other: its length, with the two
        csinc w0, w0, wzr, ne            // bytes that say so: those at least, and no more than
        ccmp w0, #2, #2, ne              // there is
        ccmp x2, x0, #0, hs
        b.lo .Loptd
        cmp w4, #0x402                   // (kind 2, four bytes)
        b.ne .Lows
        ldurh w22, [x1, #2]
        rev16 w22, w22
        cmp w22, #216                    // (One that takes less than our smallest segment is
        b.lo .Ldeny                      // told no: it is not sent more than it said. RFC 9293,
.Lows:  cmp w4, #0x303                   // 3.7.1.) Window scale (kind 3, three bytes): a shift,
        b.ne .Lonx                       // of which 14 is the most there is
        ldrb w23, [x1, #2]
        mov w5, #14
        cmp w23, w5
        csel w23, w23, w5, lo
.Lonx:  add x1, x1, x0
        subs x2, x2, x0
        b.ne .Lopt
.Loptd: bl tnote
        ldrh w0, [x25, #P_WIN]           // (And no more in one segment than it takes at all,
        rev16 w0, w0                     // which a SYN says unshifted: a segment goes whole or
        cmp w22, w0                      // not at all, and one that its window never holds
        csel w22, w22, w0, lo            // would go only when we ask what it takes: `.Ltx`,
        ldr w3, [x28, #HKO + 8]          // `tqrun`.)
        eor w3, w3, w19, lsl #14
        bic w3, w3, #0x3f
        cmp w22, #536                    // the largest of the four sizes that is not more than
        cinc w3, w3, hs                  // the client's
        cmp w22, #1220
        cinc w3, w3, hs
.ifdef OURIP6                            // (Over IPv6, 1220 is the most: with its headers that
        ldrb w0, [x25, #12]              // is the 1280 bytes every link of IPv6 has to carry, so
        tbnz w0, #7, .Lsix               // no path is too narrow for a segment of ours, and
.endif                                   // nobody has to tell us that one was.)
        cmp w22, #1440
        cinc w3, w3, hs
.Lsix:
        add w3, w3, w23, lsl #2
        add w0, w19, #1                  // (the SYN takes a sequence number, and so does ours)
        mov w4, #0x12                    // SYN|ACK. Its options: what we take in one segment,
        add x1, x27, #SYNOPT - robase    // and, if the client scales its window, that we know
        mov w2, #4                       // (and don't scale ours: 64 KB at a time is more than
        cbz w23, .Lseg                   // any request)
        mov w2, #8
        b .Lseg
.Ldeny: mov w4, #0x14                    // RST|ACK: connection refused
        add w0, w19, #1
        mov w3, #0
.Lseg0: mov w2, #0
.Lseg:  bl tcp_seg                       // x2 bytes at x1, flags w4, sequence number w3, ack w0
        b ecout

.Lnsyn: tbz w23, #4, ecout
        b.cc .Lest
        // No such connection. If this is the first packet after one of our SYN-ACKs, it is a
        // new one, in the slot `find` chose. If it acknowledges a SYN-ACK of ours but is not
        // the first (that one got lost, and its ack before it), the client will send the
        // first again: nothing to do. Anything else that expects an answer is told that there
        // is no connection (after a FIN we forget at once; and we may have been restarted).
.Lmiss: bl ckx
        b.eq .Lmake
        tst w4, #HINT
        b.eq ecout
        cbz x22, ecout
.Lrst:  mov w3, w20                      // RST, where the client's ack says
.Lrs1:  mov w4, #4
        mov w0, #0
        b .Lseg0

.if C_PORT - C_IP != 4 || C_FLG - C_PORT != 2 || C_AGE - C_FLG != 1
  .error "tcp.s (.Lmake) writes a slot's first eight bytes in one"
.endif
.if C_KIV - C_SR != 16 || PSLOT - C_ACK != 8 || C_ST - C_ACK != 4 || C_AS - C_SR != 8
  .error "tcp.s (.Lmake) writes C_ACK with zeros up to PSLOT, and zeros from C_SR up to C_KIV"
.endif
.if C_LEN - C_HS != 2
  .error "tcp.s (.Lrec) clears C_HS and C_LEN in one"
.endif
.if C_RTO - C_T0 != 4 || C_RTO + 4 > TSLOT
  .error "tcp.s (.Lwalk) writes C_T0 and C_RTO in one"
.endif
.Lmake: cbz x24, .Lrst                   // (there is no room for it: refused)
        ldr x3, [x28, #CLAIMQ]           // (the slot as `find` saw it)
.Lmk1:  ldrb w0, [x28, #NOW]             // The slot becomes this connection's. Its first eight
        ldrh w1, [x25, #P_PORTS]         // bytes: the client's address and port, its flags, and
        orr w1, w1, w0, lsl #24          // the time (C_AGE): from here on it is not one that
        sub w2, w20, #1                  // has long been quiet, for anybody to take. (The flags:
        bfi w1, w2, #18, #2              // what the SYN-ACK noted in our sequence number: the
        ldur w0, [x25, #P_IP]            // client's segment size, bits 2 and 3 of C_FLG.)
.ifdef OURIP6                            // (Over IPv6 it is 1,220 bytes at most, see `.Lsyn`,
        ldrb w16, [x25, #12]             // also for a client whose ack says that our SYN-ACK
        tbz w16, #7, .Lcl                // noted more: what the SYN-ACK noted is the client's
        and w16, w1, #1 << 19            // to send back, or not. The fourth size becomes the
        bic w1, w1, w16, lsr #1          // third.)
.Lcl:
.endif
        orr x0, x0, x1, lsl #32
        // In one step, and only if the slot still is as it was seen: another processor may
        // have taken it since for a connection of its own, or the one whose it was may be at
        // work on it again (`hold`, conn.s, has why never both happen). Then this packet is
        // as good as lost, and will come again. The slot's last processor gave it up with
        // an `stlr` (`.Lfree`, `.Lreset`; `tqrun`, which puts C_AGE back), or has not
        // touched it for longer than IDLE: all it wrote there is behind what this `ldaxr`
        // sees, and nothing of it can land on what we write from here on.
1:      ldaxr x1, [x24]
        cmp x1, x3
        b.ne ecout
        stlxr w1, x0, [x24]
        cbnz w1, 1b
        ldr w0, [x28, #HKO + 12]         // (its SYN-ACK has arrived: `tnote`)
        ldr w1, [x28, #TMMASK]
        and w0, w0, w1
        ldr x1, [x28, #TMT]
        str wzr, [x1, x0, lsl #2]
        stp w19, w20, [x24, #C_NXT]      // C_NXT; C_SND
        stp w20, wzr, [x24, #C_ACK]      // and C_ACK: what it acknowledges (and zeros to PSLOT:
        tbz x20, #32, .Lest              // C_ST, on either port)
        and x2, x2, #0x3c                // (a slot of the TLS table goes on, zeros up to C_KIV
        lsl x2, x2, #(C_FL2 - C_AS) * 8 + 2  // but for its window shift, the top four bits of
        stp xzr, x2, [x24, #C_SR]        // C_FL2)

        // Whose segment it is. The client's begins within what we take at once (64 KB)
        // of what we expect next, before it or behind: early, late, or sent again. And
        // its ack counts if it is in [C_ACK, C_SND]. (What else there can be, and what
        // becomes of it: `.Lodd`.) w8 = 0: it has all we sent; if not, bit 2 of w8: it
        // says so with the same ack as before; w7 = how far its sequence number is from
        // what we expect (`.Lopen`), w1 = C_NXT (`.Lmore`)
.Lest:  str wzr, [x25, #P_ADV]
        ldp w1, w2, [x24, #C_NXT]        // C_NXT, C_SND
        ldp w3, w5, [x24, #C_ACK]        // C_ACK; w5 = C_ST, for `.Lnfin` (0 on port 80 too:
        ldrb w0, [x24, #C_FLG]           // `.Lmake`)
        sub w7, w19, w1
        add w8, w7, #0x10, lsl #12
        lsr w8, w8, #17
        cbnz w8, .Lodd
        subs w4, w20, w3                 // how much further than before (w8 for an ack that is
        csinv w8, w23, wzr, ne           // not for all we sent: w23, which is not 0, it has an
        sub w2, w2, w3                   // ACK, and its bit 2, RST, is clear; the same ack as
        cmp w4, w2                       // before: all ones); how much there is to acknowledge
        b.hi .Loack
        b.lo .Lak1
        mov w8, #0                       // (all of it)
        tbz w0, #0, .Lnfin               // It has all we sent. If that includes our FIN, that
        tbz x20, #32, .Lfree             // was the connection
        ldrb w6, [x24, #C_FL2]
        tbnz w6, #1, .Lfree              // (F_FIN)
.Lnfin: cbz w5, .Lnhs                    // (C_ST)
        ldr w5, [x24, #C_T0]             // It has our flight. The first time: how long that
        cbz w5, .Lrtt                    // took is the round trip R (the client answers a flight
        ldr w6, [x28, #TNOW]             // at once: it has its Finished to send), and the timer
        sub w5, w6, w5                   // for what we send from now on (`tarm`) waits 3 R
        lsr w5, w5, #5                   // (TCP's own rule after one measurement, RFC 6298),
        add w5, w5, w5, lsl #1           // but a quarter of a second at least, which is what it
        mov w6, #16                      // waits while the round trip is not known, and a second
        cmp w5, w6                       // at most: a flight that had to go twice took longer
        csel w5, w5, w6, hs              // than the round trip, by the client's own timer, and
        mov w6, #64                      // a timer made of that would leave what is lost at the
        cmp w5, w6                       // end of a response lying for seconds. (In units of
        csel w5, w5, w6, lo              // 1/64 s. C_T0 = 0: known; C_RTO, and the three bytes
        stp wzr, w5, [x24, #C_T0]        // behind it: `.Lwalk`.)
.Lrtt:  ldrh w5, [x24, #C_LEN]           // (And if no record of its own is being put together,
        cbnz w5, .Lnhs                   // the handshake buffer can go to another)
        strh wzr, [x24, #C_HS]
.Lnhs:  tbz w0, #F_DEFER_BIT, .Lak1      // If that was an answer of several segments, its data
        add w0, w0, #0x100 - F_DEFER     // is acknowledged only now: no F_DEFER, and bit 8 of w0
                                         // says so to `.Linord` (0 on every other way there)
.Lak1:  str w20, [x24, #C_ACK]
        str w4, [x25, #P_ADV]
        bic w0, w0, #F_SYN
        strb w0, [x24, #C_FLG]
.Lak:   bl sm                            // w9 = 1: a response is on its way, which `.Ltx` sees
        cset w9, cs                      // to; 0: none is. (w0 = C_FLG, still: `ckx`, `sm`; and
        tbz w0, #0, .Lopen               // its bit 8, up to `.Linord`)
        cbz w8, .Lquiet                  // Closed: nothing more is taken from the client. If it
        tbnz w8, #2, .Lresend            // lacks something (our FIN at least) and asks, by
        cbnz x22, .Lresend               // sending anything but a plain new ack, it gets that
                                         // again
.Lquiet: tbnz w9, #0, .Ltx               // Nothing to say. But if a response is on its way, the
        b ecout                          // ack may have made room for more of it

        // Not this connection's segment as it stands: its sequence number is not where
        // the client's are (w8 != 0), or its ack is not for something we sent that is
        // still to be acknowledged (`.Loack`). Three things it can be:
        //   - The first packet of a new connection from the same address and port, whose
        //     predecessor we never saw end: if it is the cookie of a SYN-ACK of ours.
        //     Only if a SYN has come: a late copy of this connection's own first ack is
        //     a valid cookie too, and must not start it over.
        //   - A packet of the client's that others overtook: where its sequence numbers
        //     are, with an ack from before its last one, by less than can have been on
        //     its way at once (255 segments, C_CW's most: under 2^19 bytes). Its ack
        //     says nothing; what it carries counts.
        //   - Not the client's. Nothing of it is taken: not its ack, not its data, not
        //     its FIN, not what it says the client takes. So whoever sends in a client's
        //     name without seeing what we send it has two numbers to guess, where the
        //     client's are and where ours are, for anything at all to come of it (RFC
        //     9293, 3.10.7.4: the sequence number first; RFC 5961, 5.2: and the ack).
        //     It gets an ack, which says where we are, as RFC 9293 has it for every
        //     segment that is not what is expected (one for one, with no count kept of
        //     them: a count is something an outsider can read).
.Loack: neg w8, w4                       // (how far behind the client's last ack;
        lsr w8, w8, #19                  // w8 = 0: only its ack is old)
.Lodd:  tbz w0, #4, .Lstale              // (F_SYN)
        bl ckx
        b.ne .Lstale
        ldr x3, [x24]                    // (the slot is ours, and held: as it is)
        b .Lmk1
.Lstale: cbz w8, .Lak
.Lbare: adr x30, ecout                   // (an ack and nothing else, from where we are)
// .Lba: a segment that is an ack and nothing else, from where we are (C_SND): `tcp_send` of
// nothing, which acknowledges what `ackno` says. As `tcp_send`.
.Lba:   ldr w3, [x24, #C_SND]
        mov w4, #0x10
        mov w2, #0
        b tcp_send
.if E_DUP != 4
  .error "tcp.s (.Learly) makes E_DUP of bit 2 of w8"
.endif
        // From further on (inside our window: `.Lest`): what comes before it is late
        // (neighbours do get swapped on the way) or lost. Keep it for when that arrives, if
        // it is not empty, and say what we expect. (An empty one whose ack repeats, bit 2 of
        // w8, says of what we sent what such an ack says from where we expect the client,
        // E_DUP: `.Ltx`. A client is further on for as long as a request of its waits to be
        // sent again: `.Lbusy`.)
.Learly: cbnz x22, .Lkeep
        and w0, w8, #4
        strb w0, [x25, #P_EV]
        b .Lack
.Lkeep: adr x30, .Lack
.Lhold: mov x1, x21                      // (what is left of the segment is kept: `oohold`)
        mov w2, w22
        b oohold
.Lopen: negs w2, w7                      // how many of this segment's bytes we already have
        b.mi .Learly
        cmp w2, w22
        b.hi .Lold
        b.lo .Ltrim                      // (none: what it has is new, `.Ltrim` of nothing)
        tbnz w23, #0, .Ltrim             // (all of its data is old; a FIN after it is new)
        cbz w2, .Linord                  // (none, and it has nothing: an ack, in order)
.Lold:  cbz w22, .Lack                   // (a keep-alive probe: one byte back, no data)
        cbz w8, .Lack                    // Old data again. If the client lacks something of
                                         // ours, that is why; if not, an ack will do.
        // The client lacks the end of what we sent, from its ack on. If a response is on
        // its way, `.Ltx` sees to it; if not, `.Llres`.
.Lresend:
        tbz w9, #0, .Llres
        mov w1, #E_DUP                   // (x22 as it came: port 80, whose w22 has changed by
        cbz x22, .Ltxs                   // now, went the other way)
        mov w1, #E_RTO | E_ACK
        b .Ltxs                          // (P_EV, which said nothing so far)
.Ltrim: add x21, x21, x2                 // drop what we have, the rest is new
        sub w22, w22, w2

.Lnew:  add x23, x28, #OB                // x23 = end of our answer
.Lmore: add w0, w1, w22                  // w22 new bytes at x21, in order (w1 = C_NXT, as
        str w0, [x24, #C_NXT]            // `.Lest` or `.Lreply` read it)
        tbz x20, #32, .Lplain
        str x21, [x28, #SEGP]
        // TLS: records. One that is all in this segment is looked at where it is (`record`).
        // One that is not (and every ClientHello, whose buffer our flight will need) is put
        // together in a handshake buffer: C_LEN bytes of it are there. Its header says how
        // long it is; if that is more than the buffer holds, we can't go on.
.Lwalk: ldrb w0, [x24, #C_FLG]           // (a client we are done with gets nothing more taken
        tbnz w0, #0, .Lout               // from it)
        cbz w22, .Lreply
        ldrh w4, [x24, #C_LEN]
        cbnz w4, .Lpart
        ldr w0, [x24, #C_ST]
        cbz w0, .Lcoll
        mov x1, x21
        bl .Llen                         // w3 = the record's length: five at least, so that
        cmp w3, w22                      // fewer bytes than its header go to `.Lcoll` too,
        b.hi .Lcoll                      // whatever lies behind them
        bl record                        // (x1: w3 bytes with its header; cs: it can't be yet;
        b.cs .Lbusy                      // keeps w3)
        add x21, x21, x3
        sub w22, w22, w3
        b .Lwalk
.Lcoll: bl hsnew                         // x19 = a handshake buffer, for a record's first part
        b .Lbuf                          // (w4 = 0, still)
.Lpart: bl hsbuf                         // x19 = the one its first part is in (cs: is gone: the
        b.cs .Lreset                     // buffer was needed for others)
.Lbuf:  bl .Llenb                        // (x1 = the record there; w4 = C_LEN: so many bytes of
        mov w5, #5                       // it are there)
        csel w3, w3, w5, hs              // w3 = its length (first its header)
        cmp w3, #CHMAX
        b.hi .Lreset
        sub w2, w3, w4                   // so many bytes are wanted,
        cmp w2, w22
        csel w2, w2, w22, lo             // and so many are here
        add x0, x1, x4
        add w4, w4, w2
        strh w4, [x24, #C_LEN]
        sub w22, w22, w2
        mov x1, x21
        bl copy                          // (keeps x4)
        mov x21, x1
        bl .Llenb
        ccmp w4, w3, #0, hs
        b.lo .Lwalk                      // (not all of it yet)
        ldr w0, [x24, #C_ST]             // all there. Before the handshake it is the ClientHello,
        cbnz w0, .Lrec                   // if it is a handshake record at all (clients send a
        ldrb w0, [x1]                    // ChangeCipherSpec before a second ClientHello, for
        cmp w0, #22                      // middleboxes' sake: nothing to us);
        b.ne .Ldone0
        add x1, x1, #5
        sub w2, w3, #5
        bl handshake                     // x0 = end of our flight, which is at OB
        mov x23, x0
        add x1, x28, #OB                 // keep the flight, where the ClientHello was: a client
        sub x2, x23, x1                  // that sends its ClientHello again has to get this one
        str w2, [x19, #HS_FLEN]          // again (it may have got it already)
        ldr w0, [x24, #C_SND]
        add w0, w0, w2
        str w0, [x24, #C_RS]             // (behind it our responses will begin)
        ldr w0, [x28, #TNOW]             // (And from now to the client's answer is the
        mov w3, #16                      // connection's round trip, which its timer goes by:
        stp w0, w3, [x24, #C_T0]         // `.Lest`. Until that is known: a quarter of a second,
                                         // C_RTO; and three bytes behind it that nothing uses.)
        add x0, x19, #HS_FL
        bl copy
.Ldone0: strh wzr, [x24, #C_LEN]         // That was the record: the next one begins
        b .Lwalk
.Lrec:  bl record                        // any other is looked at like those that come in one
        b.cs .Lbusyc                     // piece (x1: w3 bytes)
        stur wzr, [x24, #C_HS]           // (and the buffer can go to another: C_HS and C_LEN)
        b .Lwalk
// .Llen: w3 = the length that the header of the record at x1 gives it; hs if w4 is five at
// least (where w4 = so many bytes of the record are there: its header is).
// .Llenb: the same of the record in handshake buffer x19: x1 = where that is.
.Llenb: add x1, x19, #HS_CH
.Llen:  ldurh w3, [x1, #3]
        rev16 w3, w3
        add w3, w3, #5
        cmp w4, #5
        ret
        // A request whose response can't be the one in hand yet (`record`): it is as good
        // as not arrived, and so is all that follows it in this segment. The client will
        // send it again.
.Lbusyc: ldr x0, [x28, #SEGP]            // (one put together: this segment's part of it leaves
        sub x0, x21, x0                  // the buffer)
        ldrh w1, [x24, #C_LEN]
        sub w1, w1, w0
        strh w1, [x24, #C_LEN]
        add w22, w22, w0
.Lbusy: adr x30, .Lout
// .Lback: the last w22 bytes that came are not taken (now) after all: w0 = C_NXT, which
// says so; and as `.Lnofin`.
.Lback: ldr w0, [x24, #C_NXT]
        sub w0, w0, w22
        str w0, [x24, #C_NXT]
// .Lnofin: the frame's FIN, if it has one, is not taken (now). Clobbers w1.
.Lnofin: ldrb w1, [x25, #P_FL]
        bic w1, w1, #1
        strb w1, [x25, #P_FL]
        ret

.Linord: tbnz w8, #2, .Lresend           // (no data: an ack. The same ack twice with something
        tbz w0, #8, .Lquiet              // outstanding: a segment of ours is missing. Bit 8 of
                                         // w0, `.Lnhs`: data of its own waits for our ack)
.Lack:  tbnz w9, #0, .Ltxa               // An ack will do: with a response that is on its way,
                                         // or by itself
        bl .Lnofin
        add x23, x28, #OB
        ldp w0, w1, [x24, #C_SND]        // C_SND, C_ACK
        cmp w0, w1
        b.ne .Lout
.Lreply: bl ooent                        // Is a segment that came early next now (x3 = the
        b.ne .Lout                       // client's place for one; eq: it is there)? Then go on
        ldr w1, [x24, #C_NXT]            // with it.
        ldp w6, w2, [x3, #OO_SEQ]        // (OO_SEQ, OO_LEN)
        subs w0, w1, w6                  // how many of its bytes we have by now
        b.mi .Lout                       // (it is still ahead)
        str wzr, [x3, #OO_TAG]
        ldrb w4, [x3, #OO_FIN]           // (0 or 1: `oohold`)
        add w5, w2, w4
        cmp w0, w5                       // (all of its data came another way: nothing, but a
        b.hs .Lout                       // FIN after it is new)
        ldrb w5, [x25, #P_FL]
        tbnz w5, #0, .Lout               // (nothing follows a FIN)
        add x21, x3, x0
        add x21, x21, #OO_DATA
        sub w22, w2, w0
        orr w5, w5, w4
        strb w5, [x25, #P_FL]
        b .Lmore
.Lpbusy: sub x21, x21, #1                // (the line's end comes again, with the rest: as the
        eor w3, w3, #0x80                // end of an empty line)
        b .Lhs
        // Port 80. A request ends with an empty line (the top bit of C_FLG: the last line
        // has just ended; CRs don't count either way) and gets the response, while nothing
        // sent before is unacknowledged and at most 4 KiB go in this turn: any more are
        // kept (`oohold`) for the ack, so a small ack cannot ask for 256 KiB at a time.
.Lplain: cbz w22, .Lreply
        ldp w0, w6, [x24, #C_SND]        // C_SND, C_ACK (w6, which `respond`, `oohold` and
        cmp w0, w6                       // `.Lback` leave alone: for `.Lpwait`)
        b.ne .Lpwait
        ldrb w3, [x24, #C_FLG]           // w3 = C_FLG, whose bit 7 is 1: the last line has
.Lhb:   ldrb w0, [x21], #1               // just ended
        cmp w0, #13
        b.eq .Lhn
        cmp w0, #10
        b.ne .Lh0
        eor w3, w3, #0x80                // a line's end: of an empty one, if the last has just
        tbnz w3, #7, .Lhn                // ended
        ubfx x0, x23, #0, #18            // so much of an answer is there (OB is 2^18 past x28,
        ldr w17, [x27, #DESC - robase + D_P80_ROOM] // which is 2 MiB-aligned, and P80_LEN is less:
        cmp x0, x17                      // k15's tools/mkimage.py); room for one more (P80_ROOM: 0
        b.hi .Lpbusy                     // for a long one, which goes when there is none)
        mov x0, x23
        bl respond                       // (at x0, which moves on; keeps w3)
        mov x23, x0
.Lh0:   and w3, w3, #0x7f
.Lhn:   subs w22, w22, #1
        b.ne .Lhb
.Lhs:   strb w3, [x24, #C_FLG]
        cbz w22, .Lreply                 // (all of it looked at; or the rest waits: `.Lpbusy`)
.Lpwait: ldr w0, [x24, #C_NXT]
        sub w0, w0, w22
        stur w0, [x25, #P_SEQ]           // (where what is kept of the segment begins:
        bl .Lhold                        // `oohold`, with its FIN if it has one)
        bl .Lback                        // (w0 = C_NXT: the same)
        tst x23, #0x3ffff                // If there is no answer (as `.Lhb` sees it: what port
                                         // 80 says is less than 2^18 bytes), and the
                                         // segment began before what is kept of it (it was not
                                         // all new to us), and its ack is the one we had: the
                                         // client lacks something
        ccmp w19, w0, #4, eq
        ccmp w20, w6, #0, ne
        b.eq .Lresend
.Lout:  bl sm
        b.cs .Ltxo
        add x1, x28, #OB                 // our answer is at OB, up to x23; it follows what we
        subs x2, x23, x1                 // sent before
        mov w4, #0x10                    // ACK
        mov w0, #0x18                    // ACK|PSH
        csel w4, w4, w0, eq
        ldrb w5, [x24, #C_FLG]
        tbnz w5, #0, .Lours              // (our answer was "no": `handshake`. We close)
        ldrb w0, [x25, #P_FL]
        tbz w0, #0, .Lsend
        ldr w0, [x24, #C_NXT]            // the client's FIN takes a sequence number and gets
        add w0, w0, #1                   // ours with the answer
        str w0, [x24, #C_NXT]
.Lours: orr w4, w4, #1
.Lsend: ldr w3, [x24, #C_SND]
        and w0, w4, #1                   // (ours takes one too)
        add w0, w0, w2
        add w0, w0, w3
        str w0, [x24, #C_SND]
        tbz w4, #0, .Lsq
        orr w5, w5, #F_CLOSED
        strb w5, [x24, #C_FLG]
        tbz x20, #32, 1f
        ldrb w0, [x24, #C_FL2]
        orr w0, w0, #F_FIN
        strb w0, [x24, #C_FL2]
1:      sub w0, w20, w3                  // If the client had all we sent and there was nothing
        orr w0, w0, w2                   // more to say, that was the connection (should our FIN
        adr x30, .Lfree                  // get lost, the client's next one is told that there
        cbz w0, tcp_send                 // is none). If not, the slot stays until the client
.Lsq:   adr x30, ecout                   // has the rest. (x2 bytes at x1, from our sequence
        b tcp_send                       // number w3; flags w4 on the last.)

        // A TLS connection whose client has had our flight (`sm`). What we send from then
        // on is cut from the response in hand, which is a stretch of the image (`geom`):
        // a record of it to a segment, so that any segment can be made again from nothing
        // but where the response began (C_RS), which record that was (C_SR) and the
        // client's ack. The client's acks let the next segments go: as many may be on
        // their way as the client takes (its window) and as C_CW says, which begins at WIN
        // and grows with what is acknowledged until something is lost, is halved then, and
        // grows slowly after that (TCP's congestion control, in a byte). What tells us
        // that a segment was lost:
        //   - an ack that repeats: once, if two segments or less are on their way (no more
        //     such acks can come), else three times (neighbours get swapped on the way,
        //     and that looks the same). The segment it asks for goes again, once;
        //   - then, an ack that moves on by no more than that segment: the one after it
        //     was lost too (had it arrived, the ack would have gone past it);
        //   - the client sending old data again (it waits for our ack: `tcp_send`), and
        //     time passing without an ack (`tqrun`).
        // A client's request for the next response waits until it has acknowledged all of
        // this one (`record`), so one response is all a connection has to know of.
        // (From `.Ltx`: w1 = so much is on its way, w4 = C_ACK, w23 = TXM, w20 = C_FLG.)
        //
        // What it asks for has gone again already. But a segment that went to a client
        // who takes nothing (`tqrun` sends one, to hear what it takes by now) was not
        // lost, it was not taken: and when the client reads again, it says so with the
        // ack it had. If a segment is all that is on its way and this ack takes it, it
        // goes once more. (An ack that does not take it gets nothing: so the two of us
        // never go round in a circle. And only one segment: where more are on their way,
        // the acks that repeat are for those that arrived behind a lost one.)
.Ltook: bl .Lwin                         // (which leaves the flags alone)
        cmp w1, w23
        ccmp w0, w1, #0, ls              // (If not: `.Lpump`, by way of `.Ladv`: P_ADV is 0
        b.hs .Lrtx                       // where the ack is the same as before)
.Ladv:  ldr w3, [x25, #P_ADV]
        cbz w3, .Lpump
        cmp w20, #F_DUP3
        b.lo .Lclr
        cbnz w1, .Lrtx                   // (After a loss: its ack has moved on, but not to the
                                         // end of what was on its way then, and nothing has been
                                         // sent since: what it asks for now was lost as well)
.Lclr:  bic w20, w20, #F_DUP3            // (C_FLG is written at `.Lpl`, where all of this ends)
        ldrb w7, [x24, #C_CW]            // The ack moved on, and nothing seems lost: more may
        mul w5, w7, w23                  // be on its way. As long as nothing ever was lost, and
        lsr w5, w5, #16                  // less than 64 KB may be: as many segments more as
        ldrb w8, [x24, #C_FL2]           // were acknowledged (twice as many each round trip);
        cbnz w5, .Lai
        tbz w8, #3, .Lss                 // (F_CA)
.Lai:   sub w0, w4, w3                   // after that, one more for every 16 KiB acknowledged;
        eor w0, w0, w4                   // and above 64 KB, for every 64 KiB (a segment or a
        lsr w0, w0, #14                  // few more each round trip: where that is one too
        cbz w5, 1f                       // many, few are lost, and each of those takes a round
        lsr w0, w0, #2                   // trip to make good)
1:      cbz w0, .Lpump
        mov w0, #1
        b .Lgrow
.Lss:   udiv w0, w3, w23
.Lgrow: add w0, w0, w7
        cmp w0, #255                     // (255 at most: all ones, of which a byte is stored)
        csinv w0, w0, wzr, lo
        strb w0, [x24, #C_CW]
        b .Lpump

.if F_CLOSED != 1 || F_DEFER != 2
  .error "tcp.s (.Ltxo) makes F_CLOSED and F_DEFER of the client's FIN and SYN"
.endif
.Ltxo:  ldrb w1, [x25, #P_FL]
        tbz w1, #0, .Ltxa
        ldr w0, [x24, #C_NXT]            // the client's FIN: ours follows what it still has to
        add w0, w0, #1                   // get. F_CLOSED, and no F_DEFER: the two low bits of
        str w0, [x24, #C_NXT]            // its flags, FIN and SYN (which none has that comes
        ldrb w0, [x24, #C_FLG]           // this far: `.Lnrst`)
        bfi w0, w1, #0, #2
        strb w0, [x24, #C_FLG]
.Ltxa:  ldrb w1, [x25, #P_EV]
        orr w1, w1, #E_ACK
.Ltxs:  strb w1, [x25, #P_EV]            // (w1 = what P_EV says from here on: `.Lresend`)
.Ltx:   bl geom
        ldp w0, w4, [x24, #C_SND]        // C_SND, C_ACK
        sub w1, w0, w4                   // so much is on its way
        ldrb w5, [x25, #P_EV]
        ldrb w20, [x24, #C_FLG]
        ldr w23, [x28, #TXM]
        tbnz w5, #1, .Lloss              // (E_RTO)
        tbz w5, #2, .Ladv                // (E_DUP)
        cbz w1, .Lpump
        cmp w20, #F_DUP3
        b.hs .Ltook
        add w20, w20, #F_DUP
        cmp w1, w23, lsl #1
        b.ls .Lloss
        cmp w20, #F_DUP3
        b.lo .Lpump
.Lloss: ldrh w0, [x24, #C_FL2]           // Something was lost: half as many may be on their
        lsr w3, w0, #9                   // way from now on (two at least): C_CW, the byte
        mov w2, #2                       // behind C_FL2
        cmp w3, w2
        csel w3, w3, w2, hs
        orr w0, w0, #F_CA
        bfi w0, w3, #8, #8
        strh w0, [x24, #C_FL2]
.Lrtx:  orr w20, w20, #F_DUP3            // (w20 = C_FLG as it will be, `.Lpl`: of the slot's,
        bl sendseg                       // `sendseg` asks for F_CLOSED and F_DEFER only, which
                                         // are as they were; w4 = C_ACK, as `.Ltx` read it: the
                                         // segment that begins with that sequence number)

.if C_CW - C_FL2 != 1 || OO_LEN - OO_SEQ != 4
  .error "tcp.s reads and writes these in pairs"
.endif
.Lpump: bl .Lwin                         // what the client takes beyond its ack (shifted as its
        tbz w5, #3, 1f                   // SYN said; but once something has been lost on a
        mov w1, #0xffff                  // connection (F_CA in C_FL2), no more than 64 KB, which
        cmp w0, w1                       // was all there could be before windows were scaled:
        csel w0, w0, w1, lo              // beyond it we only feel our way while nothing is lost),
1:      ldrb w3, [x24, #C_CW]
        mul w3, w3, w23                  // and what we let be on its way
        cmp w0, w3
        csel w0, w0, w3, lo
        ldp w6, w19, [x24, #C_SND]       // C_SND, C_ACK
        add w22, w0, w19                 // (w22 = TXLIM, w21 = TXEND from here on)
        str w22, [x28, #TXLIM]
        ldr w8, [x24, #C_RS]             // At the start of a response (C_SND is C_RS) that
        ldr w21, [x28, #TXEND]           // takes several segments (it is longer than TXM) and
        sub w5, w21, w8                  // goes at once (what the client takes reaches its
        cmp w5, #0x10, lsl #12           // end): the last byte the client sent is not
        ccmp w6, w8, #0, lo              // acknowledged before it has them all (see
        ccmp w5, w23, #0, eq             // `tcp_send`). (And no more than 64 KB: a longer one
        ccmp w22, w21, #8, hi            // is on its way for longer than a client waits for an
        b.mi .Lpl                        // ack before it asks again.)
        tbnz w20, #0, .Lpl
        orr w20, w20, #F_DEFER
.Lpl:   strb w20, [x24, #C_FLG]          // (C_FLG, with all that was said of it since `.Ltx`.)
        cmp w20, #F_DUP3                 // While the client lacks something that was on its
        b.hs .Lpa                        // way, nothing new goes: so its ack says when it has
.Lpl1:  ldr w4, [x24, #C_SND]            // it all. (`sendrun` leaves C_FLG alone.)
        subs w1, w4, w21                 // (minus w1 is left of it)
        b.pl .Lpd                        // (all of it has gone)
        subs w3, w4, w22
        b.pl .Lpa                        // (the client takes no more for now)
        cmp w1, w3                       // Minus w3 more it takes. A record goes whole or not at
                                         // all, and none that would reach further: a client
.ifdef TSO
.ifdef OURIP6                            // need not take a segment that does (Linux drops it
        ldrb w0, [x25, #12]              // whole), and then it is lost where nothing was. So:
        ldrb w1, [x28, #TSO]             // the rest of the response if it takes all of that; if
        and w0, w0, w1                   // not, a segment's worth at least, or it waits until
.else                                    // the client takes one (which its next ack says, or
        ldrb w0, [x28, #TSO]             // `tqrun` asks).
.endif                                   // Where the card cuts frames for us (w0 is not 0: it
        b.hs 2f                          // cuts what goes the way this frame came: the bit of
        cmn w3, w23                      // TSO that the frame's 13th byte names, os.s), a
        b.hi .Lpa                        // frame should be worth it. If what may go now is
        cbz w0, 2f                       // less than a third of what may be on its way at all,
        ldr w1, [x24, #C_ACK]            // and not the response's end, it waits for the acks
        sub w1, w22, w1                  // that are to come. (A small frame brings a small
        sub w3, w3, w3, lsl #2           // ack, which lets a small frame go: with that, a full
        cmp w3, w1                       // window sends three segments at a time, and as many
        b.lo .Lpa                        // frames a second as without any of this.)
2:      bl sendrun                       // (from w4 = C_SND on; w0)
        b .Lpl1
.else
        ccmn w3, w23, #0, lo             // need not take a segment that does (Linux drops it
        b.hi .Lpa                        // whole), and then it is lost where nothing was. So:
        bl sendrun                       // the rest of the response if it takes all of that; if
        b .Lpl1                          // not, a segment's worth at least, or it waits until
                                         // the client takes one (which its next ack says, or
                                         // `tqrun` asks). (From w4 = C_SND on.)
.endif
.Lpd:   b.ne .Lpa
        tbz w20, #0, .Lpa
        bl sendseg                       // (and our FIN, if it did not go with the last of it)
.Lpa:   ldrb w0, [x25, #P_EV]
        tbnz w0, #3, .Lowed              // (E_SENT)
        tbz w0, #0, .Lowed               // (E_ACK)
        bl .Lba                          // nothing went that carries our ack: a bare one
.Lowed: ldrb w2, [x24, #C_FL2]            // Is the client owed anything now?
        ldr w0, [x24, #C_ACK]            // (C_ACK again: what sends changes x19)
        sub w0, w21, w0
        tbz w2, #1, 1f                   // (F_FIN)
        cbz w0, .Lfree                   // If all it lacks is our FIN, that was the connection
        add w0, w0, #1                   // (should the FIN get lost, the client's own is told
1:      cbz w0, ecout                    // that there is none)
        tbnz w2, #2, ecout               // (F_ARMED)
        bl tarm                          // then it waits for an ack, and not for ever
        b ecout

// .Lwin: w0 = what the client says it takes beyond its ack: the frame's window, shifted as
// the connection's SYN said; w5 = C_FL2. Clobbers w7, and not the flags.
.Lwin:  ldrh w0, [x25, #P_WIN]
        rev16 w0, w0
        ldrb w5, [x24, #C_FL2]
        lsr w7, w5, #4
        lsl w0, w0, w7
        ret

        // What the client lacks (`.Lresend`) while no response is on its way: what we sent
        // is our flight, which is kept (the handshake buffer), or on port 80 the same
        // response for every request, built again: sent, all the client lacks. (w2 = how
        // much it lacks; w4 = the flags it goes with.)
.Llres: ldr w2, [x24, #C_SND]
        sub w2, w2, w20                  // so many bytes (our FIN, if it lacks that, is not one,
        ldrb w5, [x24, #C_FLG]           // and goes again too)
        and w5, w5, #F_CLOSED
        sub w2, w2, w5
        orr w4, w5, #0x18
        tbz x20, #32, .Lrecs
        cbz w2, .Lnon1
        bl hsbuf                         // the end of the flight, which is in the handshake
        b.cs .Lreset                     // buffer, unless that has gone to another connection
        ldr w5, [x19, #HS_FLEN]          // since
        subs w5, w5, w2
        b.lo ecout                       // (more than we ever sent)
        add x1, x19, x5
        add x1, x1, #HS_FL               // (it goes from where it is)
        b 1f
.Lrecs: add x0, x28, #OB                 // port 80: so many responses, the first of them
        ldr w6, [x27, #DESC - robase + D_P80_LEN] // possibly not from its start, at OB (x0 =
        add w5, w2, w6                   // the end of what is built)
        sub w5, w5, #1
        udiv w3, w5, w6
        msub w5, w3, w6, w2              // w5 = minus how much of the first one the client has:
        sub x1, x0, w5, sxtw             // x1 = where what it lacks begins
        ldr w5, [x27, #DESC - robase + D_OBMAX_DIV_P80] // (as many as there is room for:
        cmp w3, w5                       // OBMAX bytes at OB)
        csel w3, w3, w5, lo
        cbz w3, .Lnone
.Lagain: bl respond                      // (to x0, which moves on; keeps x1, w3 and w4)
        subs w3, w3, #1
        b.ne .Lagain
.Lnone: subs x2, x0, x1
        b.lo ecout
.Lnon1: tbnz w4, #0, 1f                  // (x2 bytes at x1. After our FIN: that again too)
        cbz x2, ecout
1:      mov w3, w20
        b .Lsq
.Lreset: ldr w3, [x24, #C_SND]           // we can't go on with this connection: forget it and
        stlr wzr, [x24]                  // say so (`tcp_seg` takes nothing from the slot)
        b .Lrs1

        // An ARP request for our address (all of it: what lies behind a shorter frame is the
        // frame before it) is answered; anything else that is not IPv4 for us gets nothing.
        // (w0 = type | operation << 16, w2 = RXLEN, w17 = our address)
.Larp:
.ifndef OURIP                            // (Where our address is somebody's to give: UDP over
        cmp w5, #0x45                    // IPv4, no options, not a fragment, to whatever
        ccmp w7, #17, #0, eq             // address, all of it in this frame (`.Lall`): it may
        ccmp w3, #8, #0, eq              // be what a DHCP server says, `dhcp`. And while we
        b.eq .Lall                       // have no address, nothing else of IPv4 or ARP is
.ifdef OURIP6                            // for us.)
        cbz w17, tcp6
.else
        cbz w17, ecout
.endif
.endif
        li w1, 0x01000608
        cmp w2, #42
        ccmp w0, w1, #0, hs
        ldur w3, [x25, #38]
        ccmp w3, w17, #0, eq
.ifdef OURIP6
        b.ne tcp6                        // (what is neither may be IPv6, where we have an
.else                                    // address for that: `tcp6`, entered as we are,
        b.ne ecout                       // inside `ecin`)
.endif
        bl txbuf                         // x19 = a frame for the answer
        mov x0, x19
        bl ethhdr
        ldur x1, [x25, #12]              // the request's type and header up to the operation,
        ldur x4, [x0, #-8]               // which is: reply; we are its sender (our address as
        movk x4, #0x0200                 // `ethhdr` has just put it in front of x0)
        stp x1, x4, [x0]
        str w3, [x0, #16]                // with the address that was asked for;
        ldur q0, [x25, #22]              // the request's sender is its target (and six bytes
        stur q0, [x0, #20]               // more, which are not sent)
        mov w2, #42
txout:  bl txgo                          // (`dhsend` and `nd` end here too)
        b ecout
