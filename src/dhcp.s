// dhcp.s: `dhask`, `dhsend`, `dhcp` — the DHCP client, in an image that has no address of
// its own (port of ../k15/src/dhcp.asm). With OURIP (make IP=a.b.c.d): nothing of it.

.ifndef OURIP
// Our address, where the image has none of its own: a DHCP server's to give (RFC 2131). We
// ask everybody for one (DISCOVER); a server offers one (OFFER); we ask that server for it
// (REQUEST); it says yes (ACK), and for how long. Half that time later we ask to keep it
// (REQUEST again, with the address as ours), and so on for as long as we are up. That is
// all of it: who our neighbours are and where the world is we need not be told, since
// every frame of ours answers one, and goes to where that one came from.
// All of this is the first processor's: it asks when it is time (DHT), and what may be an
// answer is given to it and no other, so what is known of the asking (DHA, DHB, DHT, DHX,
// off x26) has one reader and one writer. What the others read is the outcome, MYIP.
// If no answer comes we ask again, after 2 s, 4 s, 8 s, ... and then every 128 s, for ever.
// An address that we could not get renewed is used on: a server that gives up its address
// is no server.
.if DHA - MYIP != 4 || DHT - DHB != 4 || DHX - DHB != 8
  .error "dhcp.s reads and writes these in pairs"
.endif

// dhask (every turn of the polling loop): if it is time, ask. With no address, for one;
// with one, to keep it, as a client asks that has heard nothing from its own server:
// everybody. Every question has a number of its own (DHX, from `rand`): an answer has to
// carry it, so whoever has seen a question's number, or means to guess one, has until the
// next question. By the clock as it was last read (TNOW): a frame or an idle turn ago.
// Clobbers x0-x7, x16, x17, v0, v1 and the flags (not yet: x1, x2, x4, x7 and no more).
dhask:  ldp x7, x2, [x26, #MYIP]         // w7 = our address, w2 = DHB; above them DHA, DHT
        ldr w4, [x28, #TNOW]
        sub x1, x4, x2, lsr #32          // how late it is
        tbnz w1, #31, ecout + 12         // (not yet: the `ret` that `ecout` ends with)
        mov x16, x30
        bl ecin                          // (x19-x23 kept: what follows ends by `ecout`)
        cmp w2, #7                       // the how manieth time, up to 7: so long until the
        cinc w2, w2, lo                  // next, from now: 2 s, 4 s, ... 128 s
        mov w3, #256
        lsl w3, w3, w2
        add w4, w4, w3, lsl #3
        stp w2, w4, [x26, #DHB]          // (and DHT)
        add x0, x26, #DHX
        mov x2, #1
        bl rand                          // the question's number; behind it, as a message has
        stur w3, [x0, #-4]               // them: for how many seconds we have asked (a server
                                         // may be told to leave a client to others until it has
                                         // asked for a while), and no flags
        str w7, [x26, #DHA]              // What is asked for: our address, to keep it (cs: a
        cmp w7, #1                       // REQUEST, which names no address but as the
        // falls through                 // sender's: x2 = 0, as `rand` left it); or any (cc)

// dhsend: a DHCP message to everybody: cc: DISCOVER; cs: REQUEST, which asks to keep the
// address we have (x2 = 0), or for an address that a server has offered: then x2 | x0 are
// the 16 bytes that say so, in the place of the options' end. w7 = MYIP. 342 bytes: the
// least such a message may have (300, behind the headers), nearly all of them zero.
// Entered inside `ecin`, and ends by `ecout`. Clobbers x1-x6, x16, x17, x19, v0, v1.
dhsend: cset w3, cs
        bl txbuf                         // x19 = a frame of the card's
        mov w1, #344
1:      subs w1, w1, #8                  // (342 bytes, and two)
        str xzr, [x19, x1]
        b.ne 1b
        mov x1, #-1
        str x1, [x19]                    // To everybody,
        ldr x4, [x28, #MAC]
        movk x4, #8, lsl #48
        stur x4, [x19, #6]               // from us: IPv4,
        lsl x4, x4, #16
        stur x4, [x19, #68]              // by the owner of our card's address (chaddr: 70);
        ldp q0, q1, [x27, #DHHDR - robase]
        stur q0, [x19, #14]              // UDP from port 68 to port 67, a request
        stur q1, [x19, #30]
        ldr x4, [x26, #DHX]
        stur x4, [x19, #46]              // with the question's number, asked for so long;
        stur w7, [x19, #26]              // from our address, if we have one,
        stur w7, [x19, #54]              // which is then also what we say is ours (ciaddr).
        add x1, x19, #277
        ldr x5, [x27, #DHOPT - robase]   // Then the options: the four bytes that say there are
        eor x5, x5, x3, lsl #49          // any, which message this is (53: 1, or 3), and that
        stur x5, [x1, #1]                // this was all (255: at 285), or what x2 | x0 say
        cbz x2, 2f
        stp x2, x0, [x1, #8]
2:      add x1, x19, #14                 // (the IP header's checksum. UDP's is left out, as it
        mov w2, #20                      // may be)
        bl csum
        strh w4, [x19, #24]
        mov w2, #342
        b txout                          // (tcp.s: it goes out, and `ecout`)

// dhcp: what may be a DHCP server's message: the frame in FR, which is UDP and whole (`tcp`,
// which comes here inside its `ecin`: w4 = its checksum, 0 if right; x1 + x2 = where it
// ends, as `csum` was given them). It counts if that is right or left out (0 in its place),
// if it is from port 67 to port 68, has the number of the question we are asking, and we
// are asking (so nobody can tell us our address at a time of their choosing). Behind 240
// bytes of fixed fields come the options: which, how long, value, as far as the message
// goes (the lengths are the sender's: an option counts if all of it lies inside the
// message; one too short to have any has none, and says nothing). Three matter, and the
// first four bytes of each are kept: for how long the address is ours (51: seconds; if not
// said, for ever), which message this is (53), and what the server calls itself (54).
//   An offer (2), while we have no address and have asked for none (DHA): we ask that
//     server for the address it offers. Others' offers for the same question get nothing:
//     a request that names another server would tell the first that we take its offer
//     back.
//   Yes (5, ACK) to the address we asked for (the one offered, or ours): it is ours. Half
//     its time from now, but after 2^19 s (six days) at the latest, we ask to keep it.
//   No (6, NAK): we have no address, and ask anew a second from now.
// Ends by `ecout`. Clobbers what `tcp` may.
dhcp:   add x10, x1, x2                  // where the message ends
        ldur x0, [x25, #34]              // its ports; and above them its length and checksum:
        tst x0, #0xffff000000000000      // left out,
        ccmp w4, #0, #4, ne              // or right;
        li w3, 0x44004300
        ccmp w0, w3, #0, eq              // from port 67 to port 68;
        ldur w0, [x25, #46]
        ldp x8, x9, [x26, #DHB]          // (w8 = DHB, w9 = the number: the lower half of DHX)
        ccmp w0, w9, #0, eq              // the number of our question,
        ccmp w8, #0, #4, eq              // which we are asking
        b.eq ecout
        str wzr, [x10]                   // (Four zero bytes behind the message: what is read
        mov x0, #-1                      // of a value is the message's, or that.) What the
        stp x0, xzr, [sp, #-16]!         // options say, by number, from 51 on: four bytes each
        add x1, x25, #282                // (none yet: for ever, no message, nobody's)
1:      ldrb w2, [x1], #1                // which
        cbz w2, 2f                       // (padding is a byte)
        ldrb w3, [x1], #1                // and how long,
        ldr w0, [x1]                     // its first four bytes,
        add x1, x1, x3                   // where this one ends
2:      cmp w2, #255                     // (255: the end)
        ccmp x1, x10, #2, ne
        b.hi 3f
        sub w2, w2, #51
        cmp w2, #3
        b.hi 1b
        str w0, [sp, x2, lsl #2]
        b 1b
3:      ldp x12, x13, [sp], #16          // w12 = for how long (as it was sent); x13 = which
        and w2, w13, #0xff               // message, and (the upper half) whose
        ldr x7, [x26, #MYIP]             // (w7 = MYIP; the upper half: DHA)
        ldur w0, [x25, #58]              // the address it is about
        cmp w2, #6
        b.eq 6f
        cbz w0, ecout                    // (one that names none says nothing)
        cmp x0, x7, lsr #32
        ccmp w2, #5, #0, eq
        b.eq 7f                          // yes, to what we asked for
        cmp w2, #2
        ccmp x7, #0, #0, eq
        b.ne ecout
        str w0, [x26, #DHA]              // An offer, and our first: a REQUEST, which says
        lsr x2, x13, #16                 // whose offer it was (54), which address we ask for
        movk x2, #0x0436                 // (50), and then that this was all (255)
        movk x2, #0x0432, lsl #48
        orr x0, x0, #0xff00000000
        b dhsend                         // (cs)
6:      mov w0, #0                       // no: no address, and anew in a second
        mov w12, #0
7:      str w0, [x26, #MYIP]
        rev w12, w12                     // (seconds: 1,024 ticks are half of one)
        li w1, DHMAX
        cmp w12, w1
        csel w12, w12, w1, lo
        bl clock
        add w4, w4, w12, lsl #10
        add w4, w4, #2048
        stp wzr, w4, [x26, #DHB]         // (and DHT: we are not asking, until then)
        b ecout
.endif
