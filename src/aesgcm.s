// aesgcm.s: `open`, `seal`, `ks16`, `aes`, `aesr`, `gh1`, `sboxinit` — AES-128-GCM on
// a processor with neither AES nor 64-bit polynomial multiply instructions (port of
// ../k15/src/aesgcm.asm).
//
// AES: the S-box is in v16-v31 (`sboxinit`), looked up with tbl/tbx. GHASH: a block's bits
// are reversed in each byte (bit i of the 128 is then x^i) and it is multiplied a byte at
// a time with the 8-bit pmull, by a table of H x^8k made for each record (GT). No memory is
// indexed by anything secret, and no branch depends on it.
//
// In this file: x5, x11 = the counter block (`ks16`); v12 = the tag's mask, v13 = the hash
// (bits reversed in each byte), v15 = what `gh1` folds with; x17 = where `seal` returns.

// open: the x2 > 0 bytes at x1 are what a TLS 1.3 record held between its header and its
// tag (which is behind them); key | iv at x19 (the key's 16 bytes, 16 more, and 12), number
// w3. They are decrypted to x0, and behind them goes the tag that record should have had
// (x0 = behind that). vs (and ne): that is the tag it has (all 16 bytes are compared, whatever
// they are); vc (and eq): it is nobody's record, and nothing at x0 is to be used.
// The x86 original's `seal` with CF set, and the comparison its caller made.
open:   mov w4, #0
        // falls through

// seal: a TLS 1.3 record at x0 for the x2 bytes at x1 and, behind them inside it, the byte
// w4 (16-31: TLS has 20-23) that says what they are, under AES-128-GCM; key | iv at x19
// (the key's 16 bytes, 16 more, and 12), number w3. Returns x0 = the record's end.
// `seal` and `open`: x1-x4 (w4 = 0 after `open`) are kept; clobbers x5-x17, v0-v15, GX, GT
// and the flags (which say nothing after `seal`). Up to 16 bytes behind the x2 at x1 are
// read (and not used). What is at x1 and what is written at x0 must not overlap.
// A block at a time: the source's 16 bytes go to their place in the record, where the type
// byte and zeros are put behind the last of them, and come back as the block they make.
seal:   mov x17, x30
        ldp x14, x15, [x19]              // The eleven round keys of the key, to RK:
        add x10, x28, #RK
        mov w16, #1                      // the round constant: 1, and times x in GF(2^8) each round
        movi v4.16b, #0x40               // (`aess`)
1:      stp x14, x15, [x10], #16
        tbnz x10, #8, 2f                 // (RK ends where bit 8 turns 1)
        lsr x7, x15, #32
        fmov s0, w7                      // the last word: its S-box bytes,
        add x9, x28, #ZERO + 16
        bl aess
        fmov w7, s0
        eor w7, w16, w7, ror #8          // rotated, with the round constant,
        eor x14, x14, x7                 // on w0; then w1 ^= w0, w2 ^= w1, w3 ^= w2
        eor x14, x14, x14, lsl #32
        eor x15, x15, x14, lsr #32
        eor x15, x15, x15, lsl #32
        lsl w16, w16, #1
        tbz w16, #8, 1b
        mov w16, #0x1b
        b 1b
2:      ldr x5, [x19, #32]               // The counter block: iv ^ number | counter. Its first
        ldr w6, [x19, #40]               // 8 bytes, and the other 8 as a number (`ks16`): the
        rev x11, x6                      // iv's last four, big-endian, above a counter of 0,
        eor x11, x11, x3, lsl #32        // with the record's number on them
        movi v0.16b, #0
        bl aes                           // H = AES(0), bits reversed in each byte;
        rbit v14.16b, v0.16b
        mov w6, #0x86
        fmov s15, w6
        add x10, x28, #GT
6:      ext v1.16b, v14.16b, v14.16b, #1 // GT = H x^8k for k = 0..15, each as its even bytes,
        uzp1 v1.16b, v14.16b, v1.16b     // then its odd ones (`gh1`)
        str q1, [x10], #16
        ext v14.16b, v14.16b, v14.16b, #15
        pmull v1.8h, v14.8b, v15.8b      // (times x^8: see `gh1`)
        eor v14.16b, v14.16b, v1.16b
        tbnz x10, #8, 6b
        bl ks16                          // counter 1: what the tag's hash is masked with
        mov v12.16b, v0.16b
        movi v13.16b, #0
        add w13, w2, w4, lsr #4          // the bytes to encrypt: with the type byte, if we add it
        add w7, w13, #16                 // the record's length: with the tag
        rev16 w7, w7
        li w6, 0x030317
        orr x6, x6, x7, lsl #24          // 17 03 03, length: the header, which the tag is over too
        cbz w4, 3f
        str x6, [x0], #5                 // encrypting: the record starts with it
3:      fmov d1, x6
        bl gh1
        add x15, x0, w2, uxtw            // where the type byte goes (opening: a zero, where
        add x8, x0, x13                  // the tag goes: behind all that is encrypted)
        sub x16, x1, x0
4:      bl ks16
        ldr q1, [x0, x16]                // 16 bytes of the source (the last may be behind its end),
        str q1, [x0]
        strb w4, [x15]
        stp xzr, xzr, [x8]
        ldr q1, [x0]                     // and what is of the record in them, then zeros
        eor v0.16b, v0.16b, v1.16b
        str q0, [x0], #16                // (key stream behind the end: the tag will be there)
        cbz w4, 5f                       // The hash is over the ciphertext: what came in,
        stp xzr, xzr, [x8]               // or what went out, with zeros behind its end
        ldur q1, [x0, #-16]
5:      bl gh1
        cmp x0, x8
        b.lo 4b
        movz x6, #0x2800, lsl #48        // the header's length and the ciphertext's, in bits,
        lsl x7, x13, #3                  // big-endian
        rev x7, x7
        fmov d1, x6
        ins v1.d[1], x7
        bl gh1
        rbit v13.16b, v13.16b
        eor v0.16b, v13.16b, v12.16b
        str q0, [x8], #16                // the tag
        mov x0, x8
        ldr q1, [x1, w2, uxtw]           // (`open`: the tag that came, behind the ciphertext)
        cmeq v0.4s, v0.4s, v1.4s         // a word of ones where they are the same,
        uminv s0, v0.4s                  // ones if all four are: not a number, and so
        fcmp s0, #0.0                    // unordered with 0 (vs); if a bit differs, 0 (vc, eq)
        ret x17

// ks16: v0 = the next 16 bytes of key stream: AES of the counter block, which is x5 (its
// first 8 bytes) and x11 (its last 8, as a big-endian number: the counter is its low half,
// and counts on first). Clobbers x6, x9, v1-v7.
ks16:   add x11, x11, #1
        rev x6, x11
        fmov d0, x5
        ins v0.d[1], x6
        // falls through

// aes: v0 = AES of v0 under the round keys at RK.
// aesr: the same under the eleven round keys at x9, which must end where bit 8 of their
// address turns 1 (RK, HKS).
// aess: v0 = the S-box of each byte of v0, with x9 = ZERO + 16 and v4 = 0x40 in each byte.
// Clobbers x9, v1-v7; all other registers are left alone.
aes:    add x9, x28, #RK
aesr:   movi v4.16b, #0x40
        movi v5.16b, #0x1b
        ldp q6, q7, [x27, #SR - robase]  // ShiftRows, r (below)
        ldr q3, [x9], #16
        b 2f
1:      sshr v2.16b, v1.16b, #7          // MixColumns: with a the column and r(a) its bytes one
        shl v0.16b, v1.16b, #1           // further on, 2 a ^ 3 r(a) ^ r(r(a)) ^ r(r(r(a)))
        and v2.16b, v2.16b, v5.16b
        eor v0.16b, v0.16b, v2.16b       // 2 a (in GF(2^8))
        rev32 v2.8h, v1.8h
        eor v2.16b, v2.16b, v0.16b       // b = 2 a ^ r(r(a))
        eor v1.16b, v1.16b, v2.16b
        tbl v0.16b, {v1.16b}, v7.16b
        eor v0.16b, v0.16b, v2.16b       // r(a ^ b) ^ b
2:      eor v0.16b, v0.16b, v3.16b       // AddRoundKey
        tbl v0.16b, {v0.16b}, v6.16b     // ShiftRows
aess:   tbl v1.16b, {v16.16b, v17.16b, v18.16b, v19.16b}, v0.16b   // SubBytes: the S-box's
        sub v0.16b, v0.16b, v4.16b                                 // four quarters in turn
        tbx v1.16b, {v20.16b, v21.16b, v22.16b, v23.16b}, v0.16b
        sub v0.16b, v0.16b, v4.16b
        tbx v1.16b, {v24.16b, v25.16b, v26.16b, v27.16b}, v0.16b
        sub v0.16b, v0.16b, v4.16b
        tbx v1.16b, {v28.16b, v29.16b, v30.16b, v31.16b}, v0.16b
        ldr q3, [x9], #16
        tbz x9, #8, 1b                   // (that was the last key: no MixColumns before it)
        eor v0.16b, v1.16b, v3.16b
        ret

// gh1: the hash v13 takes in the block v1: v13 = (v13 ^ v1) H in GF(2^128), where v13 has
// (before and after) its bits reversed in each byte, and v1 does not.
// GT = H x^8k for k = 0..15 (`seal`); v15 = 0x86 in its first byte and 0 in the next seven.
// Clobbers x10, x12, v1-v11, v14, GX.
// With bit i for x^i, the block is the sum of its bytes b_k x^8k, and its product the sum
// of the b_k (H x^8k), byte times 16 bytes: the products with the even bytes of H x^8k lie
// where they belong, those with its odd bytes a byte lower. These are summed apart and
// moved up a byte at the end, by a rotation: the byte t that leaves at the top is
// t x^128 = t (x^7 + x^2 + x + 1), which is t itself at the bottom and 0x86 t more.
gh1:    rbit v1.16b, v1.16b
        eor v1.16b, v1.16b, v13.16b
        str q1, [x28, #GX]
        add x10, x28, #GX
        add x12, x28, #GT
        movi v13.16b, #0
        movi v14.16b, #0
1:      ld4r {v4.16b-v7.16b}, [x10], #4  // four bytes of the block, each in all 16 places,
        ld1 {v8.16b-v11.16b}, [x12], #64 // and H x^8k for theirs
        pmull v2.8h, v4.8b, v8.8b
        pmull2 v3.8h, v4.16b, v8.16b
        eor v13.16b, v13.16b, v2.16b
        eor v14.16b, v14.16b, v3.16b
        pmull v2.8h, v5.8b, v9.8b
        pmull2 v3.8h, v5.16b, v9.16b
        eor v13.16b, v13.16b, v2.16b
        eor v14.16b, v14.16b, v3.16b
        pmull v2.8h, v6.8b, v10.8b
        pmull2 v3.8h, v6.16b, v10.16b
        eor v13.16b, v13.16b, v2.16b
        eor v14.16b, v14.16b, v3.16b
        pmull v2.8h, v7.8b, v11.8b
        pmull2 v3.8h, v7.16b, v11.16b
        eor v13.16b, v13.16b, v2.16b
        eor v14.16b, v14.16b, v3.16b
        tbnz x12, #8, 1b                 // (GT is where bit 8 of the address is 1)
        ext v14.16b, v14.16b, v14.16b, #15
        pmull v2.8h, v14.8b, v15.8b
        eor v13.16b, v13.16b, v14.16b
        eor v13.16b, v13.16b, v2.16b
        ret

// sboxinit: the AES S-box, computed to SBOX and loaded into v16-v31, where it stays (each
// processor calls this once, at boot). With p = 3^i and q = 3^-i in GF(2^8) for all i:
// S(p) = q ^ q<<<1 ^ q<<<2 ^ q<<<3 ^ q<<<4 ^ 0x63 (rotations of the byte), and S(0) = 0x63.
// Clobbers x1, x2, x5, x7, x8. (Of q only the low byte counts: w2 holds whatever above it.)
sboxinit:
        add x8, x28, #SBOX
        mov w1, #1                       // p
        mov w2, #1                       // q
        li w7, 0x011b0963                // 0x11b, 0x09, 0x63: as each is needed, shifted down
1:      eor w1, w1, w1, lsl #1           // p = 3 p
        tbz w1, #8, 2f
        eor w1, w1, w7, lsr #16
2:      eor w2, w2, w2, lsl #1           // q = q / 3
        eor w2, w2, w2, lsl #2
        eor w2, w2, w2, lsl #4
        tbz w2, #7, 3f
        eor w2, w2, w7, lsr #8
3:      bfi w2, w2, #8, #8               // q twice: shifted down by 4 to 7, q rotated up by 4 to 1
        eor w5, w2, w2, lsr #1
        eor w5, w5, w5, lsr #2
        eor w5, w2, w5, lsr #4
        eor w5, w5, w7
        strb w5, [x8, x1]
        cmp w1, #1
        b.ne 1b
        strb w7, [x8]
        ld1 {v16.16b, v17.16b, v18.16b, v19.16b}, [x8], #64
        ld1 {v20.16b, v21.16b, v22.16b, v23.16b}, [x8], #64
        ld1 {v24.16b, v25.16b, v26.16b, v27.16b}, [x8], #64
        ld1 {v28.16b, v29.16b, v30.16b, v31.16b}, [x8]
        ret
