// conn.s: `find`, `hold`, `own`, `key`, `ckx` (and `prf`) — the tables of connections, the
// keyed hash that places them, and the SYN cookie (port of ../k15/src/conn.asm; `find6`,
// and `prf6` for the tests, only in an image with IPv6: OURIP6).
//
// In this file: x24 = a slot, x25 = FR. Nothing here touches x0-x3 (`prf` reads x1).

// (A slot's first eight bytes are all that say whose it is and since when: one load.)
.if C_IP | (C_PORT - 4) | (C_AGE - 7) | (IDLE > 254) | (BUCKET - 16)
  .error "conn.s takes a slot's first qword for address, port, flags and C_AGE; IDLE <= 254, BUCKET = 16"
.endif

// find: x24 = the slot of the connection the packet in FR belongs to, and cc. If it has
// none: cs, and x24 = the slot a new one would get, or 0 (then also eq) if there is no room
// for it. HKO = the hash of its addresses and ports (`prf`); CLAIMQ = the first eight bytes
// of the slot a new one would get, as they were seen here.
// Keeps x0-x3 (and x18 up); clobbers x4-x17, v0-v7.
// A connection is in one of two buckets of BUCKET slots, picked by two words of the keyed
// hash of its address and ports (clients can't aim at each other's buckets). A new one goes
// into the bucket with more free slots (the first, if they have as many; the last free slot
// of the bucket). If both are full, it takes the place of the connection in them that has
// been quiet for the longest, if that is longer than IDLE (about an hour): such a client
// has probably gone without saying so. If none has, the new one is refused.
// Each slot is looked at once (`own`: its first eight bytes, in one load), and what is said
// of it is said of that look: CLAIMQ is the slot as it was found free or quiet, to the bit,
// for a taker that asks for the slot in one step, if it still is so (x86: `lock cmpxchg` in
// `tcp.make`; here `ldaxr`/`stlxr`, in `tcp`'s `.Lmake`).
// The slots are ranked in one number, the smaller the better: a free one is minus the free
// ones seen in its bucket so far (so the second bucket's win only once they are more than
// the first's), one in use (C_AGE - NOW - 2) mod 256, which is 254 - how long it has been
// quiet: less than 254 - IDLE if that is longer than IDLE. (But not all of 255 units, which
// makes 255: the next packet of its own, a unit on, would leave C_AGE as it is, and it is by
// changing C_AGE that its processor says "in use": `hold`.)
find:   mov x17, x30
.ifdef OURIP6
        ldrb w4, [x25, #12]              // (the frame's type: 0x0008, or 0xdd86 for one that
        tbnz w4, #7, find6               // came over IPv6: `tcp6`)
.endif
        ldur q0, [x25, #22]              // (`prf`, of the frame in hand)
        bl prfq
.Lfhko:
        str q0, [x28, #HKO]
        ldrb w4, [x25, #P_PORTS + 2]     // (our port: 0x0050 or 0x01bb)
        ldp x10, x11, [x28, #PT]         // the table for port 80: where, how many buckets,
        mov w5, #PSLOT * BUCKET          // and a bucket's bytes;
        cbz w4, 1f
        ldp x10, x11, [x28, #TT]         // or the one for TLS
        mov w5, #TSLOT * BUCKET
1:      fmov x12, d0                     // the hash's first two words
        bl key                           // x6 = the client's address and port, as a slot has
        ldrb w8, [x28, #NOW]             // them, << 16
        adds w8, w8, #2                  // (cc, as below: for a slot that is the one sought)
        mov w14, #254 - IDLE             // w14 = the best rank so far,
        mov x13, #0                      // x13 = the slot that has it
        mov w15, #2 * BUCKET             // w15 = slots to look at
2:      ror x12, x12, #32                // A bucket's number: (hash * buckets) >> 32, of the
        umulh x24, x12, x11              // first word, then of the second (each time with the
        madd x24, x24, x5, x10           // other below it, as a fraction)
        mov w16, #0                      // w16 = - free ones seen in it
3:      ldr x9, [x24]                    // x9 = its first eight bytes (`own`)
        eor x7, x6, x9, lsl #16          // (not its flags, nor C_AGE)
        cbz x7, 9f                       // found (cc)
        sub x4, x9, x8, lsl #56
        lsr x4, x4, #56                  // its rank if it is in use (the top byte: C_AGE's),
        cbnz w9, 4f
        sub w16, w16, #1
        mov w4, w16                      // and if it is free (no address)
4:      cmp w4, w14
        b.ge 5f
        mov w14, w4
        mov x13, x24
        str x9, [x28, #CLAIMQ]
5:      add x24, x24, x5, lsr #4         // (the next slot: a 16th of a bucket on)
        sub w15, w15, #1
        tst w15, #BUCKET - 1             // (and cc)
        b.ne 3b
        cbnz w15, 2b                     // then the second bucket
        subs x24, x13, #0                // (cs; eq: no slot)
9:      ret x17
.ifdef OURIP6
// find6: `find`'s start for a frame that came over IPv6, as `tcp6` left it. The hash is of
// the client's 16 bytes, and, through the cipher a second time, of the ports (`prf6`: so
// that what one address and port is told, the cookie, is of no use to another). What
// stands for the client in a slot's four bytes of address (P_IP) is 32 bits of that hash,
// never 0: nobody can pick an address that looks like another's there, as nobody has the
// key.
find6:  ldur q0, [x25, #14]              // the address: bytes 14 to 25,
        ldur w4, [x25, #30]
        mov v0.s[3], w4                  // and 30 to 33
        add x9, x28, #HKS
        bl aesr
        ldur s1, [x25, #P_PORTS]         // (and zeros behind them)
        eor v0.16b, v0.16b, v1.16b
        add x9, x28, #HKS
        bl aesr
        mov w4, v0.s[3]
        orr w4, w4, #1
        stur w4, [x25, #P_IP]
        b .Lfhko
.endif

// hold: the slot at x24, which `find` says is the connection's whose packet is in FR, is in
// use from here on: its C_AGE says now, and w4 = what it said (when the client was last
// heard). eq unless the slot is another connection's by now.
// This is the owner's half of how a slot changes hands between processors (`find` has the
// taker's): before anything is done with a connection, for a packet of its client's or
// because its timer has run (`tqrun`), its processor says "in use" by changing one of the
// eight bytes a taker asks for, and then looks, in one load, whether the slot still is this
// connection's. The byte is read and written in one step (`ldaxrb`/`stlxrb`, where x86 has
// `xchg`), and the taker's eight are (`ldaxr`/`stlxr`), so one of the two steps comes
// first. Ours: then the taker's finds a byte changed (a slot it may take has been quiet
// for longer than IDLE, so C_AGE is not what NOW is), and it lets go. The taker's: then our
// `ldaxrb` has read what it wrote, and no load of ours behind an `ldaxrb` sees less than
// that did: the look finds the taker's address, and we let go. Never both.
// own: only that look: eq if the slot at x24 is the connection's whose packet is in FR.
// x9 = the slot's first eight bytes, as that look saw them. (And cc, always.)
// key: the same for the eight bytes x9; x6 = the client's address and port, as a slot has
// them, << 16 (`find`).
// All three keep x0-x3 and x5 (and x8, x10 up); clobber x6, x7, x9 (`hold`: and w4).
hold:   ldrb w6, [x28, #NOW]
        add x7, x24, #C_AGE
1:      ldaxrb w4, [x7]
        stlxrb w9, w6, [x7]
        cbnz w9, 1b
        // falls through
own:    ldr x9, [x24]
key:    ldur w6, [x25, #P_IP]
        ldrh w7, [x25, #P_PORTS]
        lsl x6, x6, #16
        orr x6, x6, x7, lsl #48
        eor x7, x6, x9, lsl #16          // (not its flags, nor C_AGE)
        tst x7, x7
        ret

// prf: v0 = a keyed hash of the client's address and ports and ours (twelve bytes of the
// frame at x1, behind four of zero; `find` keeps it in HKO): AES as `aesr` does it, with
// eleven round keys that are simply random, made at boot (HKS; they never leave this
// machine, and of the hash a client sees no more than the cookie). Its four words pick the
// two buckets (0, 1), make the cookie (2: W) and place a segment kept for later and a SYN
// of late (3). Keeps all but x9 and v1-v7 (x1 too). (This one is for `drain`, and for the
// tests; `find` has the frame in FR, and comes in at prfq with its 16 bytes in v0.)
prf:
.ifdef OURIP6
        ldrb w9, [x1, #12]               // (a frame of IPv6, 86 dd: its hash is `prf6`; x5 too)
        tbnz w9, #7, prf6
.endif
        ldur q0, [x1, #22]               // (four bytes of the IP header that do not count)
prfq:   mov v0.s[0], wzr
        add x9, x28, #HKS
        b aesr
.ifdef OURIP6
// prf6: the same for a frame of IPv6 at x1 as it came (before `tcp6`: for `drain`, which
// comes by way of `prf`): of its sender's address, and, through the cipher a second time,
// of its ports. This is what `find6` makes of the frame as `tcp6` leaves it. Clobbers x5,
// x9, v1-v7 (not x16: the card's `drain` has its queue there).
prf6:   mov x5, x30
        ldur q0, [x1, #22]
        add x9, x28, #HKS
        bl aesr
        ldur s1, [x1, #54]
        eor v0.16b, v0.16b, v1.16b
        add x9, x28, #HKS
        mov x30, x5
        b aesr
.endif

// ckx: w4 = 0 (and eq) if the packet in FR is the first after a SYN-ACK of ours: its ack
// is the cookie for its sequence number (see `tcp`, where a SYN is answered). Bits HINT of
// w4 are 0 if it acknowledges a SYN-ACK of ours at all. (P_SEQ and P_ACK as `tcp` has
// turned them; HKO as `find` left it.) Keeps all but x4 and x16.
ckx:    ldur w4, [x25, #P_SEQ]
        sub w4, w4, #1
        ldr w16, [x28, #HKO + 8]
        eor w4, w16, w4, lsl #14
        ldur w16, [x25, #P_ACK]
        sub w16, w16, #1
        eor w4, w4, w16
        ands w4, w4, #-64                // (the low six bits are what the SYN-ACK noted, not W)
        ret
