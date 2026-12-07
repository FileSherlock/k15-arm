// request.s: `record`, `pick`, `seek` — a client's TLS record, and the response its request
// picks (port of ../k15/src/request.asm).
//
// In this file: x24 = the connection's slot; x1 = where in the request we are, x2 = where it
// ends (the byte behind what the record says: 23, whatever the client sent); w3 = the
// client's record number (C_ST - 1); w12 = the response picked, x10 = SITE + 4 (`site`,
// os.s: two instructions off x27). Nothing of the request goes anywhere but into
// comparisons: what is sent is the site's (`geom`).

// record: one record from the client of connection x24, at x1 (x3 bytes with its header:
// what `tcp` took from the packet and bounded, 2 KiB or a handshake buffer at most).
// If it is not what the client's next record would be under its key, it is nothing to us:
// the client's Finished (which has other keys), anything forged, anything a second time;
// not a byte of it is looked at before `open` says that its tag is the client's.
// If it is, it counts. And if it is a request, the response it asks for becomes the one in
// hand (see `tcp`): for GET and HEAD the one the site has for the path, or the one that
// says there is none (or, without a Host line, the one that says no and closes the
// connection); for what else begins like a request, the one that says no and closes the
// connection. cs: that can't be yet, because the client has not acknowledged all of the
// response before: the record is then to be taken as not arrived (nothing has changed);
// cc: done with it. C_ST is not 0 (`tcp` gives a connection's records to `handshake` until
// it is). Keeps x3 (`tcp` counts on it) and x19-x23; clobbers x0-x2, x4-x17, x29, v0-v15
// and the other flags.
record: stp x3, x19, [sp, #-16]!
        mov x29, x30                     // (which none of the routines it calls change)
        ldrb w4, [x1], #5
        sub w2, w3, #21                  // what it holds, between its header and its tag
        cmp w4, #23                      // application data: what everything encrypted says it is
        ccmp w2, #0, #4, eq
        b.le 9f
        add x0, x28, #VB
        ldr w3, [x24, #C_ST]
        sub w3, w3, #1                   // the number this record must have,
        add x19, x24, #C_KIV + 44        // under the client's key
        bl open                          // VB = what it says
        b.vc 9f
        add x1, x28, #VB                 // It is the client's. Behind what it says comes the byte
1:      subs w2, w2, #1                  // that says what that is, and after it there may be zeros
        b.mi 7f                          // (zeros and no such byte: nobody's record. RFC 8446, 5.4)
        ldrb w4, [x1, x2]
        cbz w4, 1b
        cmp w4, #23
        b.ne 6f                          // (an alert: the client is leaving)
        add x2, x1, x2
        ldr x4, [x1]                     // (its first bytes: 23 or the tag behind it, if it has so few)
        movz x5, #0x4800, lsl #16        // "HEAD ", 3 bytes up (where lsl #24 moves the first 5
        movk x5, #0x4145, lsl #32        // bytes of x4)
        movk x5, #0x2044, lsl #48
        cmp x5, x4, lsl #24
        cset w19, eq                     // (1: only the head)
        add x1, x1, x19
        li w5, 0x20544547                // "GET "
        ccmp w4, w5, #4, ne
        b.ne .Lr405
        add x0, x27, #H_HOST - robase    // A request needs a Host line, and one without is told so
        bl pick_line                     // and closed (RFC 9112, 3.2)
        mov w12, #A_400
        b.ne 5f
        add x11, x1, #4                  // x11 = the path, up to a space, a question mark or the end
        ldrb w8, [x1, #3]!               // (a byte 23 at the latest); w5 = its hash (FNV-1a), which
        li w5, 0xb347da67                // the space before it starts: this, xor that space, times
        li w6, 0x01000193                // the prime is 0x811c9dc5, the hash of nothing
1:      eor w5, w5, w8
        mul w5, w5, w6
        ldrb w8, [x1, #1]!
        subs w7, w8, #' ' + 1            // (above a space, and not "?": on)
        ccmp w7, #'?' - ' ' - 1, #4, hs
        b.ne 1b                          // x1 = behind the path
        mov w12, #A_404                  // (if the site has none such)
        site x10, 4
1:                                       // The site's table of paths (tools/pack.py): from the
.if PT_MASK                              // place the hash names on, until one is empty
        and x13, x5, #PT_MASK
.else
        mov x13, #0
.endif
        ldr x15, [x10, x13, lsl #3]      // (w15 = where the place's path is, 0: nowhere)
        cbz w15, 5f
        add x15, x10, w15, uxtw          // x15 = a path of the site: before it its length, and
        ldurh w14, [x15, #-2]            // before that its response
        sub x7, x1, x11
        cmp w14, w7
        b.ne 3f
2:      cbz x7, 0f                       // (as long, and the same bytes: the same hash)
        sub x7, x7, #1
        ldrb w14, [x15, x7]
        ldrb w8, [x11, x7]
        cmp w14, w8
        b.eq 2b
3:      add w5, w5, #1
        b 1b
0:      ldurh w12, [x15, #-4]            // The response for that path. Of its forms, the one for
        adr x13, 5f                      // this client: the header lines behind the path say which
        // falls through

// pick: w12 = the form of response w12 that the client who asks for it is to get. A file can
// be in the site several times (tools/pack.py; its flags say how): as it is, and compressed,
// for a client whose Accept-Encoding names the way (brotli before gzip); and behind each of
// these, the answer for a client that has it already: one whose If-None-Match names its
// ETag, which that answer has at a known place. The request's header lines are at x1, up to
// x2; x10 = SITE + 4. (Header names are looked for at the start of a line, their letters
// small or capital; what a name's line holds is looked through as far as it goes.)
// Keeps x1-x3, x10, x19 up; clobbers x0, x4-x9, x11, x14-x17, v0-v4 and the flags. It
// returns to x13, which its caller sets (`record` falls into it, behind which it lies).
// (The response table is PICK_AT behind `pt`: x10 itself, if it is in reach, as it is
// for a site of up to 128 paths.)
.if AT_OFF + 8 < 4096
  pt .req x10
  .equ PICK_AT, AT_OFF - 4
.else
  pt .req x14
  .equ PICK_AT, 0
.endif
pick:
.if PICK_AT == 0
        addc x14, x10, AT_OFF-4          // x14 = the response table
.endif
        add x15, pt, x12, lsl #4
        ldrb w15, [x15, #PICK_AT + 12]   // w15 = what forms there are of it
        tst w15, #6
        b.eq 3f
        add x0, x27, #H_AE - robase
        bl pick_line
        b.ne 3f
        mov x11, x5                      // x11 = what the client accepts: brotli (if there is
        add x0, x27, #T_BR - robase      // such a form), or else gzip?
        tbnz w15, #2, 2f
1:      add x0, x27, #T_GZ - robase
2:      mov x5, x11
        mov w4, #10
        bl seek                          // (w9 = 2: brotli, 4: gzip)
        ldr w7, [x5]                     // Named, and not as what the client does not want
        li w8, 0x303d713b                // (";q=0" behind it)?
        ccmp w7, w8, #4, eq
        add w7, w12, #6                  // (brotli: four on; gzip: two on)
        sub w7, w7, w9
        csel w12, w7, w12, ne
        b.ne 3f
        tbnz w9, #1, 1b
3:      tbz w15, #3, 4f
        add x0, x27, #H_INM - robase
        bl pick_line
        b.ne 4f
        add x7, pt, x12, lsl #4          // (the "not modified" of the form picked: the ETag in it)
        ldr w0, [x7, #PICK_AT + 16]
        add x0, pt, x0
        addc x0, x0, ETAG_AT - AT_OFF + PICK_AT
        mov w9, #ETAG_LEN
        mov w4, #10
        bl seekn
        cinc w12, w12, eq
4:      ret x13
        .unreq pt
.Lr405: sub x7, x1, #1                   // Not a request we answer. One that begins like a request
1:      ldrb w8, [x7, #1]!               // (a method, which is any word, and a space: RFC 9110, 9.1)
        cmp w8, #':'                     // is told so. A header's line is none: its word ends with
        b.eq 6f                          // a colon. (What the record says ends before a byte 23,
        cmp w8, #' '                     // so this ends there at the latest.)
        b.hi 1b
        ccmp x7, x1, #4, eq              // (a space, and not the first byte?)
        b.eq 6f
        mov w12, #A_405
        // falls through
5:      orr w19, w12, w19, lsl #15       // (C_AS: the head flag is bit 15)
        bl geom                          // x9 = the response table, w8 = TXN, w13 = TXEND
        ldp w5, w6, [x24, #C_SND]        // w5 = C_SND, w6 = C_ACK
        eor w6, w6, w13                  // Has the client all of the response before?
        cmp w6, #1
        b.hs 8f                          // (cs: not yet)
        ldr w6, [x24, #C_SR]
        add w6, w6, w8                   // The new one's records are numbered on from its,
        stp w6, w5, [x24, #C_SR]         // and it begins where we are (C_RS)
        strh w19, [x24, #C_AS]
        ldrb w7, [x24, #C_FLG]
        bic w7, w7, #F_DUP3
        strb w7, [x24, #C_FLG]
        ldr b0, [x24, #C_CW]             // It starts with no fewer segments on their way than any
        movi v1.8b, #WIN                 // connection may start with, and no more than 64 KB of
        movi v2.8b, #44                  // them, whatever the one before got to: all at once,
        umax v0.8b, v0.8b, v1.8b         // they would be lost in heaps
        umin v0.8b, v0.8b, v2.8b
        str b0, [x24, #C_CW]
        add x14, x9, x12, lsl #4
        ldrb w14, [x14, #12]
        tbnz w14, #0, 7f                 // One after which we close. And so we do when our key has
        lsr w6, w6, #KEYLIFE             // sealed 2^24 records: it should not seal more than
        cbnz w6, 7f                      // 2^24.5 (RFC 8446, 5.5; the response in hand may take
6:      cmn w3, #3                       // 2^22.4), and we have no way to change it. (Nor may
        b.lo 1f                          // the client's counter wrap to "no ClientHello".)
7:      ldrb w7, [x24, #C_FLG]
        orr w7, w7, #F_CLOSED
        strb w7, [x24, #C_FLG]
1:      add w3, w3, #2                   // It counts
        str w3, [x24, #C_ST]
9:      tst wzr, wzr                     // (cc)
8:      ldp x3, x19, [sp], #16
        ret x29

// pick_line: eq, and x5 = what follows the header name at x0 (a byte that says how many,
// and so many bytes), if the request (x1 up to x2) has a line that begins with it; ne if
// not. As `seek`, into which it falls.
pick_line:
        mov x5, x1
        mov w4, #0
// seek: eq if the bytes at x0 (the first says how many; `seekn`: the x9 > 0 bytes at x0) are
// among those from x5 up to x2, before a byte w4 (a line's end; 0: none). The bytes at x5
// count with their bit 5 set, so that a letter is found small or capital (and a line end as
// the "*" the header names begin with). If found: x5 = behind them (if not: anything). No
// byte from x2 on is compared (up to 16 behind it are read). Gives w9 = how many they are;
// clobbers x0 (`seek`), x6-x8, x17, v0-v4 and the flags, and nothing else.
// The places where their first byte is, or the line's end, are looked for 16 at a time.
seek:   ldrb w9, [x0], #1
seekn:  sub x6, x2, x9                   // (the last place where they could begin)
        ld1r {v1.16b}, [x0]              // their first byte,
        dup v2.16b, w4                   // the line's end,
        movi v3.16b, #0x20               // and bit 5, sixteen times
1:      ldr q0, [x5]
        orr v4.16b, v0.16b, v3.16b
        cmeq v4.16b, v4.16b, v1.16b
        cmeq v0.16b, v0.16b, v2.16b
        orr v0.16b, v0.16b, v4.16b
        shrn v0.8b, v0.8h, #4            // (four bits for each place)
        fmov x7, d0
        rbit x7, x7
        clz x7, x7
        add x5, x5, x7, lsr #2           // the first of them (none: 16 on)
        cmp x5, x6
        b.hi 9f                          // (behind the last: ne)
        tbnz w7, #6, 1b                  // (none of the sixteen)
        mov x7, x9
3:      cbz x7, 9f                       // All of them here? (the first, too: it may have been
        sub x7, x7, #1                   // the line's end that stopped us)
        ldrb w8, [x5, x7]
        ldrb w17, [x0, x7]
        orr w8, w8, #0x20
        cmp w8, w17
        b.eq 3b
        ldrb w8, [x5], #1                // Not here. On, unless this is the line's end
        eor w8, w8, w4
        cbnz w8, 1b                      // (ne, as the comparison left it)
9:      add x5, x5, x9                   // (eq: behind them; ne: anywhere)
        ret
