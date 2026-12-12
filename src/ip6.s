// ip6.s: `tcp6`, `nd`, `our6` — IPv6, for an image that is built with an address (make
// IP6=...: OURIP6; port of ../k15/src/ip6.asm). Nothing of it is in an image without one.

.ifdef OURIP6
// tcp6: the frame in FR is neither IPv4's TCP for us nor ARP's question for our address
// (`tcp`, from `.Larp`: inside `ecin`, w0 = the frame's type | its bytes 20 and 21 << 16,
// w2 = RXLEN). If it is IPv6 with TCP or ICMPv6 right behind its header (no other header
// in between: nobody sends TCP that way, and a fragment is one of those), all of it in
// this frame, and its checksum right, it is one of two things. A neighbour's question who
// has our address: `nd`. Or TCP for our address (D_IP6: the one the descriptor has),
// which is made to look like the IPv4 frame that all of `tcp` knows, and goes on there
// (`.Lsum6`):
//   The 40 bytes of header go, and the segment moves down the 20 bytes by which that
//   header was longer. The frame keeps its type, which says what an answer has to look
//   like (`tcp_seg`), and the client's address, in three pieces, where an IPv4 header
//   has what nobody looks at again: bytes 14 to 25, and 30 to 33. Where the client's
//   IPv4 address would be (P_IP) goes what stands for it in a slot: `find` says what.
// So the first 64 bytes of such a frame still say who the client is and how to reach it,
// which is what the timers keep of a frame (`tarm`, `tnote`).
// Ends as `tcp` does (`ecout`). w22 = the bytes behind the header, w7 = 0 for ICMPv6,
// w23 = RXLEN less those 20 bytes.
tcp6:   ldur x1, [x25, #14]              // x1 = the header up to the addresses
        li w7, 0xff3add86                // IPv6, and behind its header: ICMPv6 that has passed
        eor w7, w7, w0                   // no router (hop limit 255: w7 = 0), or TCP (6, which
        and w3, w7, #0xffffff            // is 58 ^ 0x3c) whatever it passed;
        cmp w3, #0x3c0, lsl #12
        ccmp w7, #0, #4, ne
        ubfx w3, w1, #4, #4              // version 6
        ccmp w3, #6, #0, eq
        b.ne ecout
        ubfx x22, x1, #32, #16
        rev16 w22, w22                   // so many bytes behind the header,
        sub w23, w2, #20
        add w3, w22, #34                 // all of them in this frame (asked signed: one of
        cmp w3, w23                      // less than 20 bytes holds none)
        b.gt ecout
        and w3, w0, #0xff0000            // The checksum, TCP's or ICMPv6's, covers the
        lsr w3, w3, #8                   // addresses, the length, what follows the header, and
        strh w3, [x25, #20]              // that: all from the length on, once the two bytes
        add x1, x25, #18                 // behind it say 0 and what follows.
        add w2, w22, #36
        bl csum
        cbnz w4, ecout
        cbz w7, nd
        add x1, x25, #38
        bl our6                          // (for our address, or that was that)
        ldur q0, [x25, #22]              // The client's address: its first twelve bytes to 14,
        ldur x5, [x25, #30]
        stur q0, [x25, #14]
        orr x5, x5, #1                   // and the last four to 30, behind a P_IP that is not
        stur x5, [x25, #P_IP]            // nobody's
        strb wzr, [x25, #T_VAIN]         // (of the type, 0xdd86, the 0x86 says it all: `find`, `tcp_seg`)
        add x0, x25, #34
        add x1, x25, #54
        mov x2, x22
        bl copy
        stur w23, [x25, #P_LEN]          // (RXLEN)
        b .Lsum6                         // (x2 = w22. TCP's header at least, 20 bytes: `.Lsums`
                                         // asks, as it asks how long the header says it is)

// nd: an ICMPv6 message from a neighbour (whole, its checksum right, hop limit 255: it has
// passed no router, so nobody further away than our own link can ask: `tcp6`; w22 = its
// length). If it is a neighbour solicitation (135) for our address, and its sender says who
// it is (one from "::" asks whether the address is free: it is not, but we don't say), it
// gets the advertisement: our address is at our card's. That is all of ICMPv6 here: no
// echo, and nothing that tells us about a router, since a frame of ours goes to where the
// one it answers came from. Ends as `tcp` does.
nd:     ldrh w0, [x25, #54]
        cmp w0, #135
        ccmp w22, #24, #0, eq
        b.lo ecout
        add x1, x25, #62
        bl our6                          // (for our address, or that was that)
        ldur x4, [x25, #22]
        ldur x5, [x25, #30]
        orr x0, x4, x5
        cbz x0, ecout
        bl txbuf                         // x19 = a frame for the answer
        mov x0, x19
        bl ethhdr
        mov w8, #32                      // IPv6, 32 bytes behind the header: ICMPv6, which no
        mov w6, #0xff3a                  // router is to pass on; from our address
        bl hdr6
        stp x4, x5, [x0], #16            // to the asker's:
        li w6, 0x5a000088                // a neighbour advertisement (136; and where its sum
        mov w7, #0x60                    // goes, what the sum has to cover besides: the
        stp w6, w7, [x0], #8             // length and "ICMPv6", 32 + 58, as they lie in
        stp x8, x9, [x0], #16            // memory), asked for, and to be believed over what
        mov w7, #0x0102                  // was known, for our address: it is at this card's
        orr x6, x7, x1, lsl #16          // (option 2, 8 bytes; x1: as `ethhdr` left it)
        str x6, [x0]
        add x1, x19, #22                 // (The sum: of the addresses and the message, as they
        mov w2, #64                      // lie there. Read back from the frame, which a
        bl csum                          // segment's is not: `tcp_seg`.)
        strh w4, [x19, #56]
        mov w2, #86
        b txout

// hdr6: at x0 = a frame of ours + 12 (which moves on by 26) IPv6's header up to our
// address, which is its sender's: w8 bytes behind the header, w6 = what they are | how many
// routers it may pass << 8. x8, x9 = our address; clobbers x16.
hdr6:   movz w16, #0xdd86
        movk w16, #0x0060, lsl #16
        rev w8, w8
        stp w16, w8, [x0], #8
        strh w6, [x0], #2
        ldr x8, [x27, #DESC - robase + D_IP6]     // (the descriptor's: beyond the reach of
        ldr x9, [x27, #DESC - robase + D_IP6 + 8] // `ldp` from x27)
        stp x8, x9, [x0], #16
        ret

// our6: comes back if the 16 bytes at x1 are our IPv6 address; if not, the frame is not
// for us, and that is `tcp`'s end (`ecout`: for `tcp6` and `nd`, which are inside `ecin`).
// Clobbers x4, x5, x8, x9 and the flags, and nothing else.
our6:   ldp x4, x5, [x1]
        ldr x8, [x27, #DESC - robase + D_IP6]
        ldr x9, [x27, #DESC - robase + D_IP6 + 8]
        cmp x4, x8
        ccmp x5, x9, #0, eq
        b.ne ecout
        ret
.endif
