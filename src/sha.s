// sha.s: `keys`, `expand`, `hmac`, `sha256`, `shaout`, `shaend`, `shablk`, `copy` — SHA-256,
// HMAC-SHA256 and HKDF-Expand-Label, and the keys made with them (port of ../k15/src/sha.asm).
//
// In this file: x19 = the 32-byte secret (kept); x0 = where a result goes (it moves on by
// 32). x0-x17 and v0-v3 are scratch, x18 and x19 up are left alone.

// keys: [x0] = key | iv from the traffic secret at x19: 32 bytes of key (of which AES-128
// uses 16), then 12 of iv (+ 20 junk bytes: `expand` writes 32). x0 moves on by 64.
keys:   str x30, [sp, #-16]!
        add x1, x27, #L_KEY - robase
        mov x3, #0
        bl expand
        ldr x30, [sp], #16
        add x1, x27, #L_IV - robase
        mov x3, #0
        // falls through

// expand: [x0] = HKDF-Expand-Label(secret x19, label x1 = {L, length, text}, context: the 32
// bytes at x3, or x3 = 0 for none): 32 bytes. x0 moves on by 32.
expand: stp x0, x30, [sp, #-16]!         // (where `hmac` keeps them)
        add x0, x28, #INFO
        ldrh w4, [x1], #2
        lsr w2, w4, #8
        lsl w4, w4, #8                   // 00 L: the length asked for, and the label's with
        add w4, w4, #6 << 16             // "tls13 " in it
        str w4, [x0], #3
        ldr x4, [x27, #TLS13 - robase]
        str x4, [x0], #6                 // "tls13 " (and two bytes that are written over)
        bl copy                          // the label
        cmp x3, #0
        mov w2, #32
        csel w2, w2, wzr, ne
        strb w2, [x0], #1                // the context's length: 32 or 0
        mov x1, x3
        bl copy
        mov w4, #1
        strb w4, [x0], #1                // the first block of output, which is all of it
        add x3, x28, #HB                 // (where `hmac` puts a message: x3 = 64 + its length)
        sub x3, x0, x3
        b 1f

// hmac: [x0] = HMAC-SHA256(key = 32 bytes at x19, x2 <= 64 bytes at x1). x0 moves on by 32.
hmac:   stp x0, x30, [sp, #-16]!
        add x3, x2, #64
        add x0, x28, #HB + 64
        bl copy                          // the message behind the key's block
1:      mov w4, #0x36
        bl hpad
        mov x2, x3
        bl sha256                        // the inner hash, in the message's place
        mov w4, #0x5c
        bl hpad
        mov x2, #96
        ldp x0, x30, [sp], #16
        // falls through

// sha256: [x0] = SHA-256 of the x2 bytes at x1 (which are left alone). x0 moves on by 32.
sha256: stp x0, x30, [sp, #-16]!
        ldp q0, q1, [x28, #HT]
        stp q0, q1, [x28, #SH]
        mov x3, x2
        lsr x2, x2, #6
        bl shablk
        bl shaend
        ldp x0, x30, [sp], #16
        // falls through

// shaout: the hash whose state is at SH to [x0], which moves on by 32 (clobbers v0, v1).
shaout: ldp q0, q1, [x28, #SH]
        rev64 v0.16b, v0.16b             // (a pair of words, swapped and little-endian, is 8
        rev64 v1.16b, v1.16b             // big-endian bytes the wrong way round)
        stp q0, q1, [x0], #32
        ret

// hpad: HB = the key at x19, each byte xored with w4, in a block of 64. x1 = HB, x0 = HB + 64.
hpad:   ldp q0, q1, [x19]
        dup v2.16b, w4
        eor v0.16b, v0.16b, v2.16b
        eor v1.16b, v1.16b, v2.16b
        add x1, x28, #HB
        stp q0, q1, [x1]
        stp q2, q2, [x1, #32]
        add x0, x1, #64
        ret

// shaend: the state at SH takes in the end of a message of x3 bytes: its last x3 mod 64
// bytes, at x1, with the padding (0x80, zeros, the length in bits), made in PADB (which is
// 8 bytes past a multiple of 64: the zeros end where the address's low six bits do).
// Clobbers x0-x17, v0-v3.
shaend: mov x17, x30
        add x0, x28, #PADB
        movi v0.16b, #0
        stp q0, q0, [x0]
        stp q0, q0, [x0, #32]
        stp q0, q0, [x0, #64]
        stp q0, q0, [x0, #96]
        and x2, x3, #63
        bl copy
        mov w4, #0x80
        strb w4, [x0]
        add x0, x0, #64                  // (the first multiple of 64 behind the 0x80)
        and x0, x0, #~63
        lsl x3, x3, #3
        rev x3, x3
        str x3, [x0], #8
        add x1, x28, #PADB
        sub x2, x0, x1
        lsr x2, x2, #6                   // one block, or two if the length didn't fit the first
        mov x30, x17
        // falls through

// shablk: the state at SH takes in the x2 blocks of 64 bytes at x1 (x1 moves on; x2 may be
// 0). Clobbers x2, x4-x16, v0-v3, WK and the 256 bytes below the stack pointer; x0, x3, x17
// and up are left alone.
// The message schedule first, four words at a time: W on the stack, W + K at WK. Then the
// rounds, two at a time. The state's words lie in pairs, the second of a pair first:
// b a | d c | f e | h g, so that c and d are one register and g and h another (the upper
// half the first), and so is the state where it is kept. a-h: w4, w5, x7, x7, w8, w9, x11,
// x11; after two rounds, (c, d) = (a, b) and (g, h) = (e, f) are one `orr` each.
shablk: cbz x2, 9f
        sub sp, sp, #256
1:      add x12, x28, #KT
        add x13, x28, #WK
        mov x14, sp
2:      ld1 {v0.16b, v1.16b}, [x1], #32  // W[0..15]: the block's words (big-endian)
        rev32 v0.16b, v0.16b
        rev32 v1.16b, v1.16b
        st1 {v0.4s, v1.4s}, [x14], #32
        ld1 {v2.4s, v3.4s}, [x12], #32
        add v2.4s, v2.4s, v0.4s
        add v3.4s, v3.4s, v1.4s
        st1 {v2.4s, v3.4s}, [x13], #32
        tbz x13, #6, 2b                  // (WK + 64 is where bit 6 turns 1)
3:      ldur q0, [x14, #-64]              // W[j..j+3] for j = 16, 20, .. 60: W[j-16] +
        ldur q1, [x14, #-60]             // s0(W[j-15]) + W[j-7] + s1(W[j-2])
        ldur q2, [x14, #-28]
        add v0.4s, v0.4s, v2.4s
        ushr v2.4s, v1.4s, #7
        sli v2.4s, v1.4s, #25
        ushr v3.4s, v1.4s, #18
        sli v3.4s, v1.4s, #14
        eor v2.16b, v2.16b, v3.16b
        ushr v3.4s, v1.4s, #3
        eor v2.16b, v2.16b, v3.16b
        add v0.4s, v0.4s, v2.4s
        ldur d1, [x14, #-8]              // (s1 of the two words before: of W[j-2], W[j-1],
        ushr v2.2s, v1.2s, #17           // then of the new W[j], W[j+1])
        sli v2.2s, v1.2s, #15
        ushr v3.2s, v1.2s, #19
        sli v3.2s, v1.2s, #13
        eor v2.8b, v2.8b, v3.8b
        ushr v3.2s, v1.2s, #10
        eor v2.8b, v2.8b, v3.8b
        add v0.4s, v0.4s, v2.4s
        ushr v2.2s, v0.2s, #17
        sli v2.2s, v0.2s, #15
        ushr v3.2s, v0.2s, #19
        sli v3.2s, v0.2s, #13
        eor v2.8b, v2.8b, v3.8b
        ushr v3.2s, v0.2s, #10
        eor v2.8b, v2.8b, v3.8b
        ext v2.16b, v2.16b, v2.16b, #8
        add v0.4s, v0.4s, v2.4s
        str q0, [x14], #16
        ldr q1, [x12], #16
        add v1.4s, v1.4s, v0.4s
        str q1, [x13], #16
        tbnz x13, #8, 3b                 // (WK is where bit 8 of the address is 1)
        ldp w5, w4, [x28, #SH]
        ldr x7, [x28, #SH + 8]
        ldp w9, w8, [x28, #SH + 16]
        ldr x11, [x28, #SH + 24]
        eor x16, x5, x7, lsr #32         // b ^ c (`maj`)
        fmov d3, x2
        add x2, x28, #WK
5:      ldp w12, w13, [x2], #8           // W + K of two rounds
        add w12, w12, w11                // + h
        add x13, x13, x11, lsr #32       // (+ g: the second round's h)
        ror w14, w8, #6
        eor w14, w14, w8, ror #11
        eor w14, w14, w8, ror #25
        add w12, w12, w14                // + S1(e)
        eor x14, x9, x11, lsr #32
        and w14, w14, w8
        eor x14, x14, x11, lsr #32
        add w12, w12, w14                // + ch(e, f, g): t1
        orr x11, x9, x8, lsl #32         // (g, h) two rounds on: (e, f)
        add w9, w7, w12                  // e' = d + t1 (in f's place: f is in x11 now)
        ror w14, w4, #2
        eor w14, w14, w4, ror #13
        eor w14, w14, w4, ror #22
        add w12, w12, w14                // + S0(a)
        eor w15, w4, w5                  // a ^ b (the next round's b ^ c)
        and w16, w16, w15
        eor w16, w16, w5                 // maj(a, b, c) = ((a ^ b) & (b ^ c)) ^ b
        add w6, w12, w16                 // a' = t1 + S0(a) + maj
        ror w14, w9, #6                  // The second round: a' a b c e' e f g.
        eor w14, w14, w9, ror #11
        eor w14, w14, w9, ror #25
        add w13, w13, w14
        eor w14, w8, w11
        and w14, w14, w9
        eor w14, w14, w11
        add w13, w13, w14
        add x8, x13, x7, lsr #32         // e'' = c + t1 (its low half)
        ror w14, w6, #2
        eor w14, w14, w6, ror #13
        eor w14, w14, w6, ror #22
        add w13, w13, w14
        eor w16, w6, w4
        and w15, w15, w16
        eor w15, w15, w4
        orr x7, x5, x4, lsl #32          // (c, d) two rounds on: (a, b)
        add w4, w13, w15                 // a''
        mov w5, w6
        tbnz x2, #8, 5b
        fmov x2, d3
        stp w5, w4, [sp]                 // (where W was) the eight words, which the state
        str x7, [sp, #8]                 // takes in
        stp w9, w8, [sp, #16]
        str x11, [sp, #24]
        ldp q0, q1, [sp]
        ldp q2, q3, [x28, #SH]
        add v0.4s, v0.4s, v2.4s
        add v1.4s, v1.4s, v3.4s
        stp q0, q1, [x28, #SH]
        subs x2, x2, #1
        b.ne 1b
        add sp, sp, #256
9:      ret
// copy: x2 bytes from x1 to x0 (x2 may be 0). Both move on, x2 = 0; clobbers x16. Eight
// bytes at a time, then single ones: where x0 is 1 to 7 above x1, not as a byte at a time.
copy:   subs x2, x2, #8
        b.lo 2f
1:      ldr x16, [x1], #8
        str x16, [x0], #8
        subs x2, x2, #8
        b.hs 1b
2:      adds x2, x2, #8
        b.eq 4f
3:      ldrb w16, [x1], #1
        strb w16, [x0], #1
        subs x2, x2, #1
        b.ne 3b
4:      ret
