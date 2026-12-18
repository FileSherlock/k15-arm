// tls.s: `handshake`, `hrrmsg`, `derint`, `thash` — the TLS 1.3 handshake: the ClientHello,
// a HelloRetryRequest, the key schedule and our flight (port of ../k15/src/tls.asm).
//
// In this file: K = the middle of the key schedule's slots (S_... are from there: every slot
// is one `add` off x28); x19 = the secret that sha.s's routines take. In `handshake`:
// x22 = the ClientHello (where it came, then where it is in the transcript), later the
// transcript's end so far; x21 = behind the ClientHello in the transcript: where our
// ServerHello (or HelloRetryRequest, or the two bytes of an alert) is made.
// Only `handshake` is called from other files (as in k15); `kx`, `kx1`, `hm32`, `shello`,
// `thx`, `thx0`, `th1` are this file's own helpers.
.equ K, SLOTS + 128
.if (F_HRR - 8) | (S_D - S_ES - 32) | (S_HS - S_D - 32) | (S_TS - S_HS - 32) | (S_TH - S_TS - 32) | (R_Y - R_X - 32)
  .error "tls.s counts on F_HRR being bit 3, and on which slots are neighbours (`handshake`, `kx`)"
.endif
.if TR & 0xffff                  // (and k15's tools/mkimage.py: CHMAX + EECERT_LEN + 0x200 <= 0x10000)
  .error "`thash` takes the transcript's length from the low 16 bits of where it ends"
.endif

// handshake: the ClientHello message at x1 (w2 bytes: what its record holds; up to 300 bytes
// from x1 can be read whatever w2 is), connection slot x24 (C_ST = 0: no handshake yet).
// Writes our flight to OB and returns x0 = its end. It is one of:
//   the ServerHello, a ChangeCipherSpec, and the rest in one sealed record: the keys are in
//     C_KIV (ours, then the client's: key | iv, 44 bytes each), C_ST = 1, the low four bits
//     of C_FL2 are 0;
//   a HelloRetryRequest (the client has x25519, but sent no share for it): F_HRR is set in
//     C_FL2, and C_KIV holds the ClientHello's hash until the next one comes;
//   an alert of seven bytes (a client we can't serve): F_CLOSED is set in C_FLG.
// Keeps x19-x23 (and the fixed x24-x28); clobbers x0-x17, x29, v0-v15, the flags. It calls
// nothing outside sha.s, aesgcm.s and curves.s.
handshake:
        stp x19, x30, [sp, #-32]!
        stp x21, x22, [sp, #16]
        mov x22, x1
        add x0, x28, #TR                 // The transcript. If this is the ClientHello we asked
        ldrb w19, [x24, #C_FL2]          // for (below), it begins with what stands for the
        tbz w19, #3, 1f                  // first one, its hash, and with our request, which is
        orr x19, x19, x2, lsl #8         // made again from this one (the two have the same
        movz w4, #0x00fe                 // session id and suites)
        movk w4, #0x2000, lsl #16
        str w4, [x0], #4                 // (fe 00 00 20: a message that is a hash of 32 bytes)
        add x1, x24, #C_KIV
        mov x2, #32
        bl copy
        bl hrrmsg
        mov x1, x22                      // (w19's low byte is C_FL2 until our ServerHello is
        lsr x2, x19, #8                  // made; x2 is kept above it here)
1:      mov x22, x0                      // the ClientHello, as the transcript has it
        ldr w8, [x1]                     // (w8 = its first four bytes, as they came: its type
        sub w13, w2, #4                  // and length are judged below, whatever w2 is; w13 =
        bl copy                          // the length it should say)
        mov x21, x0                      // behind it
        // What the client offers. Behind the session id, the cipher suites and the compression
        // methods come the extensions: type, length, data (two bytes each for the first two).
        // Three matter: the versions (43: TLS 1.3 must be among them), the groups (10: is
        // x25519 among them?) and the key shares (51: group, length, key; ours is group 29
        // with 32 bytes). Every length is the client's: an extension counts if all of it lies
        // inside the ClientHello, and what is looked at inside one lies inside that extension.
        // (The x25519 share is found by walking the key shares, not by searching for its four
        // bytes 00 1d 00 20: a client's other key shares are a kilobyte of random-looking
        // bytes, which can hold those four.)
        // w2 (0 now: `copy` left it so), bit 0: TLS 1.3 is offered, bit 8: x25519 is.
        // (Up to the first extension, what lies behind the ClientHello may be read as if it
        // were its own: that judges nothing, as an extension that begins behind its end ends
        // behind it too. All of it is in reach: the transcript has room for a ClientHello of
        // any size, and the buffer behind it for the 64 KiB more that its lengths can say.)
        mov x11, #0                      // where the x25519 share's key is (0: nowhere)
        ldrb w7, [x22, #38]              // w7 = the session id's length
        add x12, x22, x7
        ldrh w5, [x12, #39]!             // x12 = at the cipher suites' length
        rev16 w5, w5
        add x9, x12, x5                  // x9 + 2 = behind them: the compression methods
        ldrb w5, [x9, #2]
        add x1, x9, x5
        add x1, x1, #5                   // behind them and the extensions' length
.Lh_nxt:
        ldr w5, [x1], #4                 // which it is, and its length
        rev w5, w5
        add x0, x1, #2                   // (behind a length of two bytes)
        add x1, x1, w5, uxth
        cmp x1, x21                      // x1 = where this extension ends
        b.hi .Lh_seen
        lsr w5, w5, #16
        cmp w5, #51
        b.eq .Lh_ks
        mov w4, #0x1d00                  // The groups: is x25519 among them?
        cmp w5, #10
        b.eq .Lh_list
        cmp w5, #43
        b.ne .Lh_nxt
        sub x0, x0, #1                   // The versions (after a length of one byte): is TLS
        mov w4, #0x0403                  // 1.3 among them?
.Lh_list:
        ldrh w3, [x0], #2                // (is the word w4 among the words up to the extension's end?)
        cmp x0, x1
        b.hi .Lh_nxt
        cmp w3, w4
        b.ne .Lh_list
        orr w2, w2, w4                   // (03 04 has bit 0 and not bit 8, 00 1d bit 8 and not bit 0)
        b .Lh_nxt
.Lh_ks: add x5, x0, #36                  // The key shares: group, length, key
        cmp x5, x1
        b.hi .Lh_nxt
        ldr w5, [x0], #4
        rev w5, w5
        eor w3, w5, #0x20
        cmp w3, #0x1d0, lsl #12          // (x25519, 32 bytes: 00 1d 00 20)
        csel x11, x0, x11, eq
        add x0, x0, w5, uxth
        b .Lh_ks
        // A client we can't serve is told so, and that is the connection: one that has no
        // TLS 1.3 (an alert "protocol version"), one that does not name our cipher suite,
        // one that has no x25519, or sent no share for it after being asked ("handshake
        // failure"), or one whose share makes the shared secret all zeros ("illegal
        // parameter", RFC 8446, 7.4.2). It gets nothing that only looks like an answer.
        // (w3 = the alert's two bytes: 02, fatal, and which it is.)
.Lh_seen:
        mov w3, #0x0a02                  // (10, "unexpected message": the first is a
        rev w5, w8                       // ClientHello, type 1, RFC 8446, 4)
        eor w5, w5, #0x01000000          // (w5 = the length it says, if that is its type)
        lsr w6, w5, #24
        cbnz w6, .Lh_no
        mov w3, #0x4602                  // (70)
        tbz w2, #0, .Lh_no
        mov w3, #0x3202                  // (50, "decode error": a session id is 32 bytes at
        cmp w7, #32                      // most, RFC 8446, 4.1.2: our ServerHello has the
        ccmp w5, w13, #0, ls             // client's, and with a longer one its lengths would
        b.ne .Lh_no                      // not fit their one byte; and the message is as long
                                         // as it says, which is what the record holds: 01, and
                                         // in three bytes its length without these four)
        ldrh w6, [x9, #2]                // (47, "illegal parameter": of compression methods
        cmp w6, #1                       // there is one, none: 01 00, RFC 8446, 4.1.2. TLS 1.3
        b.ne .Lh_47                      // is among the client's versions, so it has
                                         // extensions, and x9 + 2 is where these are)
        mov w3, #0x2802                  // (40)
1:      ldrh w6, [x12, #2]!              // Ours, 13 01 (AES-128-GCM), among the client's cipher
        cmp x12, x9                      // suites (two bytes each, from behind their length up
        b.hi .Lh_no                      // to x9 + 2: they lie inside the ClientHello, or TLS 1.3
        cmp w6, #0x113                   // would not have been found behind them)
        b.ne 1b
        cbnz x11, .Lh_has
        tbnz w19, #3, .Lh_no             // (asked once already)
        tbz w2, #8, .Lh_no
        // No share for x25519, but the client has it: it is asked for a ClientHello with
        // one (a HelloRetryRequest, which is all of our flight this time). The connection
        // goes on waiting for a ClientHello, and keeps, where its keys will be, the hash of
        // this one: the transcript has that in its place.
        orr w6, w19, #F_HRR
        strb w6, [x24, #C_FL2]
        add x0, x24, #C_KIV
        mov x1, x22
        sub x2, x21, x22
        bl sha256
        mov x0, x21                      // (made where a ServerHello is, and sent as one is,
        adr x30, .Lh_send                // with nothing behind it to seal: x22 is still the
        // falls through to `hrrmsg`, which returns to .Lh_send (ClientHello, before it)

// hrrmsg: a HelloRetryRequest for the ClientHello at x22, to x0 (which moves on): a
// ServerHello as we make them (`shello`), but with the random that says what it is,
// SHA-256("HelloRetryRequest"), and of the key share only the group we want one for.
// Keeps x18 and up but x29; clobbers x1-x17, x29, v0-v3 (CRYPTO: v0-v5), the flags; two
// bytes behind where x0 ends are written too. (k15's takes the ClientHello in rsi; nothing
// outside this file calls it.)
hrrmsg: mov x29, x30
        add x0, x0, #6                   // (behind the type, length and version)
        add x1, x27, #L_HRR - robase
        mov x2, #17
        bl sha256
        mov w6, #52 << 24
        bl shello
        sturb w3, [x0, #-5]              // two bytes of key share (w3: `shello`),
        mov w3, #12
        sturb w3, [x0, #-15]             // twelve of extensions,
        sub x0, x0, #2                   // and no key's length behind the group
        ret x29

.Lh_47: mov w3, #0x2f02                  // (47)
.Lh_no: strh w3, [x21]                   // An alert: its two bytes, where a ServerHello is
        ldrb w4, [x24, #C_FLG]           // made, go out as that does (and as little behind
        orr w4, w4, #F_CLOSED            // them), but in a record of alerts: 15 03 03 00 02
        strb w4, [x24, #C_FLG]           // (our FIN goes with it: `tcp_fin`)
        mov w2, #2
        mov w5, #0x0315
        b .Lh_rec
.Lh_has:
        add x0, x28, #E                  // a fresh secret: our X25519 scalar
        mov x2, #4
        bl rand
        add x0, x21, #6                  // ServerHello (RFC 8446, 4.1.3): a random of our own
        mov x2, #4                       // behind where its type, length and version go,
        bl rand
        mov w6, #86 << 24                // these, the client's session id, our suite, the
        bl shello                        // extensions, the key share's header ...
        mov x1, x11
        bl xdh                           // ... + our key share; R_X = the shared secret
        b.eq .Lh_47
        and w4, w19, #0xf0               // Nothing that comes now fails: C_FL2's low four bits
        strb w4, [x24, #C_FL2]           // go (the window's shift stays)
        mov x4, x0                       // the ServerHello's end (`copy` keeps x4). Behind it:
        add x1, x27, #EECERT - robase    // EncryptedExtensions + Certificate (behind the
        ldr w2, [x27, #DESC - robase + D_EECERT_LEN] // descriptor, which says how long)
        bl copy
        mov x22, x0
        add x1, x28, #TR                 // The transcript's hash starts over: from its
        ldp q0, q1, [x28, #HT]           // beginning, with the state every hash begins with
        bl th1                           // TH = the hash as far as the ServerHello
        // The key schedule: what comes before the shared secret is the same every time
        // (boot made it: `secrets`). x0 is left by each call 32 bytes behind what it made,
        // which is where the next thing goes, if the slots' order lets it.
        add x19, x28, #K + S_D1
        add x0, x28, #K + S_HS
        add x1, x28, #R_X
        bl hm32                          // HS = the handshake secret
        add x1, x27, #L_SHTS - robase
        bl kx                            // TS = the server handshake traffic secret (of HS)
        add x1, x27, #L_DER - robase     // What the master secret is derived from (of HS), for
        add x3, x28, #K + S_EH           // a moment where the hash was (it has served, and
        bl expand                        // the next one comes there)
        sub x19, x0, #32
        add x0, x28, #K + S_ES
        add x1, x28, #K + S_Z
        bl hm32                          // ES = the master secret
        add x19, x28, #K + S_TS
        add x1, x27, #L_FIN - robase
        mov x3, #0
        bl expand                        // D = the finished key (of TS)
        add x0, x28, #KH
        bl keys                          // KH = the handshake key and iv (of TS)
        bl thx                           // TH = the hash as far as the Certificate
        add x0, x28, #CVB                // CertificateVerify content: 64 spaces | context | hash
        movi v0.16b, #0x20
        stp q0, q0, [x0], #32
        stp q0, q0, [x0], #32
        add x1, x27, #CVCTX - robase
        mov x2, #34
        bl copy
        ldp q0, q1, [x28, #K + S_TH]
        stp q0, q1, [x0]
        sub x1, x0, #98
        mov x2, #130                     // the hash to sign: over the last 32 bytes of what
        bl sha256                        // it is the hash of (`sha256` has read them by then)
        sub x1, x0, #32
        bl sign                          // r and s
        add x0, x22, #10                 // The CertificateVerify message: 0f 00 00 n+6 | 04 03 |
        add x1, x28, #R_X                // 00 n+2 | 30 n | r | s, the two as DER INTEGERs (n
        bl derint                        // bytes)
        add x1, x1, #32
        bl derint
        sub x2, x0, x22                  // n + 10: at byte 3 it is 4 too many, at byte 7 it is
        ldr x4, [x27, #CVH - robase]     // 8 too many, which the constant has taken off (and
        add x4, x4, x2, lsl #24          // the first carries into the 03 behind it, a 04 then):
                                         // 0f 00 00 -4 | 03 03 00 -8 (CVH, os.s)
        add x4, x4, x2, lsl #56
        str x4, [x22]
        lsl w2, w2, #8                   // 30 n: 0x30 + ((n + 10) << 8) - (10 << 8)
        sub w2, w2, #0x9d0
        strh w2, [x22, #8]
        bl thx0                          // TH = the hash as far as CertificateVerify
        movz w4, #0x0014                 // Finished: 14 00 00 20, and the HMAC of that hash
        movk w4, #0x2000, lsl #16        // under the finished key
        str w4, [x22], #4
        mov x0, x22
        add x19, x28, #K + S_D
        add x1, x28, #K + S_TH
        bl hm32
        bl thx0                          // TH = the hash of all of it
        add x0, x28, #K + S_D
        add x1, x27, #L_CATS - robase
        bl kx                            // D = the client application traffic secret (of ES)
        add x1, x27, #L_SATS - robase
        bl kx1                           // HS = the server application traffic secret (of ES)
        sub x19, x0, #32
        add x0, x24, #C_KIV
        bl keys                          // our key and iv, where the connection keeps them
        sub x19, x19, #S_HS - S_D        // (`keys` writes 20 bytes too many: where the
        add x0, x28, #KA                 // client's go), and the client's, which go behind
        bl keys                          // them: made aside, as behind ours those 20 bytes
        add x0, x24, #C_KIV + 44         // would not be the connection's
        add x1, x28, #KA
        mov x2, #44
        bl copy
        mov w4, #1                       // (C_ST was 0: its handshake is done)
        str w4, [x24, #C_ST]
        count 1, w4
        // The flight: the message at x21 (a ServerHello or a HelloRetryRequest: its fourth
        // byte is its length without the first four, as a session id is 32 bytes at most), in
        // a record: 16 03 03 00 and its length.
.Lh_send:
        ldrb w2, [x21, #3]
        add w2, w2, #4
        mov w5, #0x0316
.Lh_rec:
        movk w5, #0x0003, lsl #16        // (w2 bytes at x21 in a record of type w5)
        add x0, x28, #OB
        orr x4, x5, x2, lsl #32
        str x4, [x0], #5                 // (and three bytes more, which the message covers)
        mov x1, x21
        bl copy
        subs x2, x22, x1                 // What lies behind it in the transcript, as far as its
        b.ls .Lh_out                     // end x22 (HelloRetryRequest, alert: x22 is before it):
        sub x4, x5, #2                   // Behind the ServerHello's record a ChangeCipherSpec,
        movk x4, #0x0101, lsl #32        // 14 03 03 00 01 01, whatever the client is: it is to
        str x4, [x0], #6                 // pass over one at any time before our Finished (RFC
        mov w3, #0                       // 8446, 5), and to what stands in between and takes
        mov w4, #0x16                    // this for TLS 1.2, what follows is then that
        add x19, x28, #KH                // connection's encrypted rest (D.4). Then the rest in
        bl seal                          // one record of handshake messages, number 0, under
.Lh_out:                                 // the handshake key. x0 = the flight's end
        ldp x21, x22, [sp, #16]
        ldp x19, x30, [sp], #32
        ret

// kx: `expand` with the secret that was made last, which lies in the slot before the one
// x0 says (x19 = x0 - 32), and with the transcript's hash for its context; kx1: with the
// secret that x19 says already. x0, x1 and what they give: as `expand`.
kx:     sub x19, x0, #32
kx1:    add x3, x28, #K + S_TH
        b expand

// hm32: `hmac` of the 32 bytes at x1 (x0, x19 and what it gives: as `hmac`).
hm32:   mov x2, #32
        b hmac

// shello: a ServerHello but for its random and its key: x0 = behind the random (38 bytes
// into the message), x22 = the ClientHello, w6 = the message's length without its first
// four bytes and without the session id, shifted left 24 (86; 52 for a HelloRetryRequest).
// Writes the first six bytes (type 2, the length in one byte, the version 03 03: ours, not
// the client's) before the random, and behind it the client's session id with its length,
// our cipher suite, the extensions' length, the version and the key share's header
// (SHTAIL). Of the client's bytes only the session id is taken. Returns x0 = behind that:
// where the key goes, and w3 = 2 in its low byte. Clobbers x1-x3, x16, x17.
shello: mov x17, x30
        mov w3, #0x0303
        sturh w3, [x0, #-34]
        add x1, x22, #38
        ldrb w2, [x1]
        add w3, w6, w2, lsl #24
        orr w3, w3, #2
        stur w3, [x0, #-38]              // 02 00 00 and the length
        add x2, x2, #1
        bl copy                          // the session id behind its length
        add x1, x27, #SHTAIL - robase
        mov x2, #19
        mov x30, x17
        b copy

// derint: the 32-byte number at x1 (little-endian; x1 is kept) as a DER INTEGER to x0,
// which moves on: no more bytes than it takes, and a zero byte in front if the first has
// its top bit set. Clobbers x2-x4 and the flags; up to two bytes behind where x0 ends are
// written too. (r and s of a signature: nothing secret decides what is done here.)
derint: mov w2, #32
1:      sub w2, w2, #1
        ldrb w4, [x1, x2]                // the first byte that is not zero (or the last one)
        cbnz w4, 2f
        cbnz w2, 1b
2:      add w3, w2, w4, lsr #7           // so many bytes behind the first of what is written
        lsl w3, w3, #8
        add w3, w3, #0x102               // 02, their number,
        str w3, [x0], #2                 // (and two zero bytes:
        add x0, x0, x4, lsr #7           // the first stays, if the top bit asks for it)
3:      ldrb w4, [x1, x2]
        strb w4, [x0], #1
        subs w2, w2, #1
        b.pl 3b
        ret

// thx: `thash` for the transcript's end in x22 (`handshake` has it there); thx0: for its
// end in x0, which x22 then says too.
thx0:   mov x22, x0
thx:    mov x4, x22
// thash: S_TH = SHA-256 of the transcript, which lies from TR up to x4. The transcript is
// hashed as it grows: TSH is its state after the whole blocks before TPOS, and each call
// takes in the whole blocks that have come since, then finishes a copy of that state.
// th1: the same for a transcript that begins anew: x1 = TR, v0 | v1 = the state HT.
// Returns x0 = behind S_TH. Clobbers x0-x17, x29, v0-v3 (CRYPTO: v0-v5), the flags.
thash:  ldr x1, [x28, #TPOS]
        ldp q0, q1, [x28, #TSH]
th1:    mov x29, x30
        stp q0, q1, [x28, #SH]           // (`shablk` works on the state at SH)
        and x3, x4, #0xffff              // the transcript's length (TR is a multiple of 64 KiB,
        sub x2, x4, x1                   // as x28 is of 2 MiB, and the transcript is shorter)
        lsr x2, x2, #6
        bl shablk
        str x1, [x28, #TPOS]
        ldp q0, q1, [x28, #SH]
        stp q0, q1, [x28, #TSH]
        bl shaend
        add x0, x28, #K + S_TH
        mov x30, x29
        b shaout
