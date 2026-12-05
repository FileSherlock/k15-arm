// curves.s: `xdh`, `freeze`, `sign`, `rand`, `stock`, `binv`, `comb`, `vm` (`fmul`, `fsqr`,
// `fas`), `inv`, `ecinit` — X25519 and ECDSA on P-256 (port of ../k15/src/curves.asm).
//
// Elliptic curves: 256-bit arithmetic mod m in four limbs of 64 bits, weakly reduced, in a
// 16-register machine. ../k15/tools/ec.py has the formulas, the bounds that make this safe
// and a model of all of it; tools/ecgen.py makes of them the programs that `vm` runs where
// they lie in the image (X_...), and says which register is which (V_...).
// None of this branches on, or indexes with, anything secret.
//
// In this file: x19 = the program (`vm` leaves it behind the one it ran, and what lies there
// is often what is run next: tools/ecgen.py lays them out so), x20 = the field in use
// (FP256, FN256, F25519: `ecinit` makes them), x21 = where the 16 registers are (REGS;
// `stock` and `binv` run a program on other memory), x22, x23, x29 = what the routine at
// hand keeps across `vm`. The five that are called from elsewhere, `xdh`, `sign`, `stock`,
// `rand` and `ecinit`, keep x19-x23; x0-x17, x29, v0-v14 and the flags are scratch, v16-v31
// are never touched.
.if (POOL & 0x3fff) | (TABE & 0x1ffff) | (TABP - TABE - 0x20000) | (NPOOL - 64) | (F_M - 32) | (FP256 - REGS - 512)
  .error "curves.s counts on where these are (`comb`, `stock`, `binv`, `inv`)"
.endif

// xdh: our X25519 key share for the secret E (clamped as in RFC 7748: a multiple of 8, so
// every point of small order makes R_X = 0) to x0 (which moves on 32 bytes), and R_X = the
// secret we share with the client whose key share is at x1. eq: that secret is zero, and
// the share to be refused; ne: it is not.
// Our share is E times the base point: 64 additions from the table TABE. The secret is E
// times the client's point: the ladder. Both end in a division, which they share.
xdh:    mov x16, x30
        bl ecin
        stp x0, x1, [sp, #-16]!
        add x20, x28, #F25519            // (and E: a field's scalar is its first member)
        ldr x6, [x20]
        and x6, x6, #-8
        str x6, [x20]
        ldr x6, [x20, #24]
        and x6, x6, #0x7fffffffffffffff
        orr x6, x6, #0x4000000000000000
        str x6, [x20, #24]
        add x19, x27, #X_INITED - robase
        bl vm
        add x23, x28, #TABE
        bl comb
        ldr x1, [sp, #8]
        ldp q0, q1, [x1]
        stp q0, q1, [x21]                // E0 = the client's u,
        ldrb w6, [x21, #31]
        and w6, w6, #0x7f                // which has 255 bits (RFC 7748)
        strb w6, [x21, #31]
        bl vm                            // KEYINIT (behind MADDED): our share as E1 / E2; the
        mov w22, #254                    // ladder, from the top bit down. Its two points, X Y
1:      lsr w6, w22, #3                  // and Z T, change places when a bit differs from the
                                         // one before it (bit 255 is 0, and so is bit 0: no
                                         // change after the last). (One processor: the card's
                                         // own ring holds what comes meanwhile; no `bdrain`.)
        ldrh w6, [x20, x6]               // (the byte the bit is in, and the next)
        eor w6, w6, w6, lsr #1
        and w7, w22, #7
        lsr w6, w6, w7
        tst w6, #1                       // ne: they change places
        add x7, x21, #V_X
3:      ldr x8, [x7]
        ldr x9, [x7, #64]
        csel x10, x9, x8, ne
        csel x9, x8, x9, ne
        str x9, [x7, #64]
        str x10, [x7], #8
        tbnz x7, #6, 3b                  // (X Y are the upper half of 128 bytes at a multiple of that)
        add x19, x27, #X_STEP25519 - robase
        bl vm
        subs w22, w22, #1
        b.pl 1b
        bl vm                            // XPRE (behind STEP25519): T0 = the denominators' product,
        bl inv
        add x19, x27, #X_XPOST - robase
        bl vm                            // E1 = our share, X = the secret
        add x1, x21, #V_E1
        bl freeze
        ldr x0, [sp], #16
        ldp q0, q1, [x1]
        stp q0, q1, [x0], #32
        add x1, x21, #V_X
        bl freeze
        orr x4, x4, x5
        orr x6, x6, x7
        orr x4, x4, x6
        cmp x4, #0
        b ecout

// freeze: the number at x1 (four limbs, below 2^256) becomes itself mod 2^255 - 19 (and
// x4-x7; clobbers x8, x9). Bit 255 is worth 19; with 19 more, the sum is the answer plus
// 2^255 if the number was 2^255 - 19 or more, and the answer plus 19 if not.
freeze: ldp x4, x5, [x1]
        ldp x6, x7, [x1, #16]
        mov w9, #19
        and x8, x9, x7, asr #63
        add x8, x8, #19
        and x7, x7, #0x7fffffffffffffff
        adds x4, x4, x8
        adcs x5, x5, xzr
        adcs x6, x6, xzr
        adc x7, x7, xzr
        bic x8, x9, x7, asr #63
        and x7, x7, #0x7fffffffffffffff
        subs x4, x4, x8
        sbcs x5, x5, xzr
        sbcs x6, x6, xzr
        sbc x7, x7, xzr
        stp x4, x5, [x1]
        stp x6, x7, [x1, #16]
        ret

// sign: an ECDSA signature of the 32-byte hash at x1 under our key: r to R_X, s = (hash +
// r d) / k to R_Y, both canonical (four limbs). The half that needs no hash, x(k G) and
// 1 / k for a fresh random nonce k, is taken from a stock that `stock` makes: each is used
// once (POOLN says how many are left, and has let go of this one before it is looked at).
sign:   mov x16, x30
        bl ecin
        mov x22, x1
1:      ldr w23, [x28, #POOLN]
        cbnz w23, 2f
        bl stock
        b 1b
2:      sub w23, w23, #1
        str w23, [x28, #POOLN]
        add x1, x28, #POOL
        add x1, x1, x23, lsl #7
        add x0, x21, #V_T1
        mov x2, #96
        bl copy                          // T1 = X of k G, T2 = 1 / Z, T3 = R^2 / k
        add x20, x28, #FP256
        add x19, x27, #X_FIN - robase
        bl vm                            // X = r
        add x20, x20, #FSIZE             // mod n:
        mov x2, #32
3:      ldrb w6, [x22], #1               // E0 = the hash as a number
        sub x2, x2, #1
        strb w6, [x21, x2]
        cbnz x2, 3b
        bl vm                            // SIGN (behind FIN): Y = s
        b ecout

// rand: x2 times 64 random bits to x0 (which moves on), from the processor's generator
// (RNDR; on a Pi the RNG200, as Linux's iproc-rng200.c asks it): every secret there is but
// the key in the image. Clobbers x4-x7; x2 = 0 after. Each is compared with the one before
// it. A generator that says the same twice is stuck, and then this is the machine's end:
// every nonce would be the same, which gives the key away. (That it says it succeeded
// proves nothing. The first is compared with zero, which is what a generator stuck there
// would say.)
rand:
.if VIRT
        mrs x4, s3_3_c2_c4_0             // RNDR (eq: it has none just now)
        b.eq rand
.else
        li w5, RNG200                    // (one processor: with more of them, its FIFO
        mov w7, #0                       // would need a lock: RNGL)
2:      ldr w6, [x5, #0x24]              // RNG_FIFO_COUNT: until it holds a word,
        tst w6, #0xff
        b.eq 2b
        ldr w6, [x5, #0x20]              // RNG_FIFO_DATA: which a read takes out;
        extr x4, x6, x4, #32             // two of them are a draw
        eor w7, w7, #1
        tbnz w7, #0, 2b
.endif
        ldr x5, [x28, #RLAST]
        cmp x4, x5
        b.eq reset
        str x4, [x28, #RLAST]
        str x4, [x0], #8
        subs x2, x2, #1
        b.ne rand
        ret

// stock: one step towards the next NPOOL nonces k with their x(k G) and R^2 / k: either one
// more k and its k G, or, when all are there, the divisions: two for all of them (`binv`).
// The polling loop does a step whenever it has nothing else to do and the stock is empty
// (POOLN = 0, and only then: a step writes where the nonces in use are), `sign` as many as
// it takes.
// k G is 64 additions from the table TABP, which holds (j + 1) 16^i G: starting from 2^255 G
// (an entry itself, with the 1 that is its Z), for the nibbles of k - 2^255 - 0x1111...1
// (ec.py says why). k is 256 random bits, whatever number that is.
// A nonce's place is 128 bytes of POOL: X | Y (then the product of the Z before it, then)
// 1 / Z | Z (then the product of the k before it, then) R^2 / k | k. It gets X Y Z T as they
// are.
stock:  mov x16, x30
        bl ecin
        add x23, x28, #POOL
        add x20, x28, #FP256
        ldr w22, [x28, #POOLFILL]
        tbnz w22, #13, 1f                // (NPOOL of 128 bytes: 2^13)
        add w6, w22, #128
        str w6, [x28, #POOLFILL]
        add x22, x23, x22
        add x0, x21, #V_T
        mov x2, #4
        bl rand                          // T = k
        add x21, x21, #V_T               // (registers from T: 0 = k, 7 = KD, 10 = KOFFV)
        add x20, x20, #FSIZE
        add x19, x27, #X_FILLK - robase
        bl vm                            // KD = k - KOFFV mod n
        sub x20, x20, #FSIZE
        sub x21, x21, #V_T
        add x0, x21, #V_X
        sub x1, x23, #POOL - TABP - (63 * 16 + 7) * 128
        mov x2, #96
        bl copy                          // X Y Z = 2^255 G
        sub x23, x23, #POOL - TABP
        bl comb
        mov x0, x22
        add x1, x21, #V_X
        mov x2, #128
        bl copy
        b ecout
1:      add x23, x23, #32
        bl binv                          // 1 / Z for all of them,
        add x23, x23, #32
        add x20, x20, #FSIZE
        bl binv                          // R^2 / k for all of them
        mov w4, #NPOOL
        stp w4, wzr, [x28, #POOLN]       // (and POOLFILL = 0)
        b ecout

// binv: each of the NPOOL numbers at x23 + 32 + 128 i becomes what `inv` makes of it in the
// field at x20, 32 bytes below where it was, with one `inv` for all: of their product
// (Montgomery's trick). Before each number the product of those before it is made; then,
// from the last one down, the inverse of the product so far times the product before is
// that one's inverse, and times the number itself the inverse of the product before, which
// takes the number's place. Before the first, the product is whatever is there, which is
// not 0 in the field: an Y of a point of P-256 (none has y = 0), and then what the first
// pass left in a Z's place (1 / that Y, as a number: it is n with a chance of 2^-256).
// x23 is as it was after; clobbers x19, x21, x22 and what `vm` does. (The registers lie
// where the numbers do: 0 = the product before a number, 1 = the number, 4 = the product
// with it, 5 = the number after it.)
binv:   mov x29, x30
1:      mov x21, x23
        add x19, x27, #X_BFW - robase
        bl vm
        add x23, x23, #128
        tbz x23, #13, 1b                 // (NPOOL of them: 8 KiB from a multiple of 16 KiB)
        ldp q0, q1, [x23]
        stp q0, q1, [x23, #32]
        sub x21, x23, #V_T0              // (T0 = the product of all, T1 = the same, behind it)
        bl inv
2:      sub x23, x23, #128
        mov x21, x23
        add x19, x27, #X_BBW - robase
        bl vm
        tst x23, #(NPOOL - 1) * 128
        b.ne 2b
        ret x29

// comb: to the point in X.. are added, for i = 0 .. 63, entry number (nibble i of the
// field's scalar: E, KD) of the 16 entries of window i of the table at x23 (TABE, TABP),
// each as the field's curve adds one (MADDED, MADD256). Clobbers x23, x29, v0-v14 and what
// `vm` does. Of a window all 16 entries are read, and of each one every byte is taken or
// left (by a mask that is all ones for the one wanted): which one it was shows neither in
// time nor in what the cache holds. An entry is 128 bytes, of which 96 count; a table is
// 128 KiB from a multiple of that, so where x23 is says which window it is at.
comb:   mov x29, x30
1:      ldr x6, [x20, #F_INV]            // 0: edwards25519, 1: P-256
        add x19, x27, #X_MADDED - robase
        add x19, x19, x6, lsl #6         // (MADD256 is 64 bytes on)
        ubfx x8, x23, #15, #2            // i / 16: the limb,
        ldr x3, [x20, x8, lsl #3]
        lsr x8, x23, #9                  // 4 i (and more, of which a shift takes no notice)
        lsr x3, x3, x8
        and w3, w3, #15
        dup v0.4s, w3                    // how many entries until the one wanted
        movi v1.16b, #0xff
2:      cmeq v2.4s, v0.4s, #0
        add v0.4s, v0.4s, v1.4s
        ld1 {v3.16b-v6.16b}, [x23], #64
        ldp q7, q8, [x23], #64
        bit v9.16b, v3.16b, v2.16b
        bit v10.16b, v4.16b, v2.16b
        bit v11.16b, v5.16b, v2.16b
        bit v12.16b, v6.16b, v2.16b
        bit v13.16b, v7.16b, v2.16b
        bit v14.16b, v8.16b, v2.16b
        tst x23, #0x7ff
        b.ne 2b
        st1 {v9.16b-v12.16b}, [x21]      // E0-E2 = the entry
        stp q13, q14, [x21, #64]
        bl vm
        tst x23, #0x1ffff
        b.ne 1b
        ret x29

// vm: run the program at x19 in the field at x20 on the registers at x21. x19 = behind the
// program after; clobbers x0-x17, v0, v1 and the flags, and nothing else. A program is 2
// bytes an operation, a << 4 | b, then op << 4 | dst; a zero byte ends it (tools/ecgen.py).
// op is the rows of the product a b: 4, or 1 (a has one limb), or 3 | 8 (a is b: a square);
// 0 is a + b and 8 is a - b.
vmend:  ret x17
vm:     mov x17, x30
vmop:   ldrb w6, [x19], #1
        cbz w6, vmend
        ldrb w7, [x19], #1
        and x0, x7, #15
        add x0, x21, x0, lsl #5          // dst
        lsr w1, w6, #4
        add x1, x21, x1, lsl #5          // a
        and x2, x6, #15
        add x2, x21, x2, lsl #5          // b
        ubfx w4, w7, #4, #3
        lsr w10, w7, #7
        cbz w4, fas
        // falls through

// fmul: the four limbs at x0 = those at x1 times those at x2 in the field at x20: mod 2^255
// - 19, or divided by 2^256 mod M for the Montgomery fields; below 2^256 either way. The
// product, eight limbs on the stack, is w4 rows (`frows`) of the limbs at x2 times one at
// x1: 4; or 1, if the number at x1 has one limb; or, with x10 = 1, 3 rows that are a limb
// shorter each time: the six products of two different limbs of a number, which `fsqr`
// makes its square of.
fmul:   movi v0.16b, #0
        stp q0, q0, [sp, #-64]!
        stp q0, q0, [sp, #32]
        add x9, sp, #32
        add x2, x2, #32
        sub x3, x10, #4
        mov x8, #0
        bl frows
        cbz x10, fred
        // falls through

// fsqr: the square, of the six products: twice them, and the four squares added, two limbs
// each from the lowest on.
fsqr:   sub x1, x1, #24
        mov x9, sp
        adds x12, xzr, xzr               // (the limb below, and no carry)
1:      ldr x11, [x1], #8
        ldp x15, x16, [x9]
        mul x14, x11, x11
        umulh x11, x11, x11
        extr x12, x15, x12, #63
        extr x15, x16, x15, #63
        adcs x14, x14, x12
        adcs x11, x11, x15
        mov x12, x16
        stp x14, x11, [x9], #16
        and x13, x1, #31                 // (a number lies at a multiple of 32)
        cbnz x13, 1b
        // falls through

// fred: the eight limbs on the stack, reduced, to x0.
fred:   ldr x8, [x20, #F_INV]
        mov x3, #-4
        add x9, sp, #32
        cbnz x8, fmont
        mov w11, #38                     // 2^255 - 19: what is above 2^256 counts 38 times
        add x2, sp, #64                  // (a row: the high half times 38, to the low half),
        mov w4, #1
        bl frow
        ldp x6, x7, [sp, #16]
        ldp x4, x5, [sp], #64
        mul x13, x13, x11                // and so does what that brought above it,
        adds x4, x4, x13
        adcs x5, x5, xzr
        adcs x6, x6, xzr
        adcs x7, x7, xzr
        b 4f                             // and the last carry (to a number that is small now)
// Montgomery: four times, the multiple of M that makes the lowest limb zero is added, and
// that limb dropped. The four limbs stay below 2^256 after a round (they were, the multiple
// is below 2^64 M, and 2^256 - M is more than 2^192), so the rounds are done on the low half
// alone, and the high half is added at the end: below 2^256 + M.
fmont:  ldp q0, q1, [sp, #32]
        stp q0, q1, [x0]                 // (the high half waits where the result goes)
        tbnz x8, #1, 2f                  // (-1/n has bit 1 set)
        // p of P-256, where -1/M is 1: the multiple is the lowest limb's, m. M is 2^256 -
        // 2^224 + 2^192 + 2^96 - 1, so with the limb it cancels m M comes to m 2^32 from the
        // second limb on, m (1 - 2^32) from the fourth on and m above it: shifts, no
        // multiplication.
        ldp x4, x5, [sp]
        ldp x6, x7, [sp, #16]
1:      mov x13, x4
        lsr x11, x4, #32
        adds x4, x5, x13, lsl #32
        adcs x5, x6, x11
        adcs x6, x7, x13
        adc x7, x13, xzr
        subs x6, x6, x13, lsl #32
        sbc x7, x7, x11
        add x3, x3, #1
        cbnz x3, 1b
        b 3f
2:      mov x1, sp                       // any other M: four rows of M, times the lowest limb
        add x2, x20, #F_M + 32           // times -1/M, in the place of the high half
        mov w4, #4
        mov x10, #0
        bl frows
        ldp x4, x5, [sp, #32]
        ldp x6, x7, [sp, #48]
3:      add sp, sp, #64
        ldp x11, x12, [x0]
        ldp x13, x14, [x0, #16]
        adds x4, x4, x11
        adcs x5, x5, x12
        adcs x6, x6, x13
        adcs x7, x7, x14
4:      bl ffix
fput:   stp x4, x5, [x0]
        stp x6, x7, [x0, #16]
        b vmop

// fas: the four limbs at x0 = those at x1 + those at x2 if x10 = 0, minus them if x10 = 1,
// in the field at x20: weakly reduced, as its operands are. If the sum left 2^256, M is
// taken off (`ffix`), and once more if that was not enough, which shows in the carry of
// that correction (ec.py: it can take two). a - b is all of that for 2^256 - 1 - a and b,
// taken from 2^256 - 1 again: what has left 2^256 there has gone below 0 here.
fas:    ldp x4, x5, [x1]
        ldp x6, x7, [x1, #16]
        ldp x11, x12, [x2]
        ldp x13, x14, [x2, #16]
        neg x3, x10
        eor x4, x4, x3
        eor x5, x5, x3
        eor x6, x6, x3
        eor x7, x7, x3
        adds x4, x4, x11
        adcs x5, x5, x12
        adcs x6, x6, x13
        adcs x7, x7, x14
        bl ffix
        bl ffix
        eor x4, x4, x3
        eor x5, x5, x3
        eor x6, x6, x3
        eor x7, x7, x3
        b fput

// ffix: if the carry is set, 2^256 - M of the field at x20 is added to x4-x7 (as M's limbs
// the other way round, and the carry: 1 more), and the carry is that sum's; if it is clear,
// nothing, and it stays clear. Clobbers x8, x11-x14.
ffix:   csetm x8, cs
        ldp x11, x12, [x20, #F_M]
        ldp x13, x14, [x20, #F_M + 16]
        bic x11, x8, x11
        bic x12, x8, x12
        bic x13, x8, x13
        bic x14, x8, x14
        adcs x4, x4, x11
        adcs x5, x5, x12
        adcs x6, x6, x13
        adcs x7, x7, x14
        ret

// frows: w4 times: the limb at x1 (which moves on a limb), times x8 if that is not 0, times
// the -x3 limbs that end at x2, is added to the limbs that end at x9, and what that carries
// is put behind them; then x9 moves on a limb, and x3 by x10. x11 = the last multiplier,
// x13 = the last carry; clobbers x12, x14-x16, w4 = 0. (frow: one row, w4 = 1, of x11.)
frows:  ldr x11, [x1], #8
        cbz x8, frow
        mul x11, x11, x8
frow:   mov x12, x3
        adds x13, xzr, xzr
2:      ldr x14, [x2, x12, lsl #3]
        ldr x15, [x9, x12, lsl #3]
        mul x16, x14, x11
        umulh x14, x14, x11
        adcs x16, x16, x13
        adc x13, x14, xzr
        adds x16, x16, x15
        str x16, [x9, x12, lsl #3]
        add x12, x12, #1
        cbnz x12, 2b
        adc x13, x13, xzr
        str x13, [x9], #8
        add x3, x3, x10
        sub w4, w4, #1
        cbnz w4, frows
        ret

// inv: T1 = T0 ^ (m - 2) in the field at x20: the inverse, or for a Montgomery field R^2 /
// it of a raw number, 1 / it of a stored one; there T1 = T0 is asked for. Clobbers T0 (for
// 2^255 - 19: T2 and T3), x19, x22 and what `vm` does. (The exponent is no secret.)
// A Montgomery field goes bit by bit, from bit 1 up: T0 is squared (ISQ), and T1 multiplied
// by it for a bit that is set (IMUL, behind ISQ). The bits are those of M - 2, read off M,
// which lies behind the field's scalar: bit 256 + i of the two is bit i of M.
// 2^255 - 19 goes 5 bits at a time (tools/ecgen.py): 50 times T3 = T3^32 (ISTEP) and T1 =
// T1 T3 (ISMUL, behind ISTEP): the bits that are read there are all set.
// x19 = behind IMUL or ISMUL after, where the program lies that makes a table entry.
inv:    stp x23, x30, [sp, #-16]!
        ldr x6, [x20, #F_INV]
        mov w23, #257
        add x22, x27, #X_ISQ - robase
        cbnz x6, 1f
        add x19, x27, #X_IPRE - robase
        bl vm                            // T1 = x^11, T3 = x^31
        mov w23, #512 - 50
        add x22, x27, #X_ISTEP - robase
1:      mov x19, x22
        bl vm
        lsr w6, w23, #6
        ldr x6, [x20, x6, lsl #3]
        tst w23, #0xc0
        b.ne 2f
        sub x6, x6, #2                   // (the lowest limb of M - 2)
2:      lsr x6, x6, x23
        tbz w6, #0, 3f
        bl vm
3:      add w23, w23, #1
        tbz w23, #9, 1b
        ldp x23, x30, [sp], #16
        ret

// ecinit (boot): the three fields, the constant registers and the two tables.
// A field is: its scalar (the number whose nibbles `comb` looks up: KD, E; or KOFFV) | M |
// -1/M mod 2^64 (0 for 2^255 - 19, which is reduced its own way and has M = 2^256 - 38,
// twice the prime). What was 0 at boot is counted on: the register ZERO, the upper limbs
// of the others.
ecinit: mov x16, x30
        bl ecin
.if !VIRT
        li w5, RNG200                    // the generator on (iproc-rng200.c): RNG_CTRL's
        ldr w6, [x5]                     // field RBGEN = 1
        and w6, w6, #0xffffe000
        orr w6, w6, #1
        str w6, [x5]
.endif
        add x0, x28, #FP256
        mov x4, #-1
        lsr x5, x4, #32
        neg x6, x5
        stp x4, x5, [x0, #F_M]           // p of P-256: 2^64 - 1, 2^32 - 1, 0, 2^64 - 2^32 + 1
        stp xzr, x6, [x0, #F_M + 16]
        mov x7, #1
        str x7, [x0, #F_INV]             // (-1/p = 1)
        add x1, x27, #NLOW - robase
        ldp x5, x6, [x1], #16            // n of P-256: its low half is data, then 2^64 - 1,
        stp x5, x6, [x0, #FSIZE + F_M]   // 2^64 - 2^32
        lsl x5, x4, #32
        stp x4, x5, [x0, #FSIZE + F_M + 16]
        ldr x5, [x1], #8
        str x5, [x0, #FSIZE + F_INV]     // (-1/n)
        mov x5, #-38
        stp x5, x4, [x0, #2 * FSIZE + F_M]
        stp x4, x4, [x0, #2 * FSIZE + F_M + 16]
        mov x5, #0x1111111111111111      // what a nonce loses before its nibbles are looked up
        orr x6, x5, #0x8000000000000000
        stp x5, x5, [x0, #KOFFV - FP256]
        stp x5, x6, [x0, #KOFFV - FP256 + 16]
        str x7, [x21, #V_ONE]
        li w5, 121665
        str x5, [x21, #V_A24]
        add x0, x21, #V_D                // D = our key (times R mod n), C = 2 d of edwards25519,
        mov x2, #160                     // X, Y, Z = its base point (as fractions: what lies
        bl copy                          // behind them is their Z)
        // The table for edwards25519: window i has j 16^i B for j = 0 .. 15, as
        // (y + x, y - x, 2 d x y). One row is: the point 16^i B as such an entry in E0-E2,
        // then 16 times: the sum so far to the table, and that point added to it.
        add x20, x28, #F25519
        add x23, x28, #TABE
1:      bl tabent                        // (where entry 0 goes, which is written again)
        sub x23, x23, #128
        add x19, x27, #X_EROW - robase   // E0-E2 = it, X.. = nothing
2:      bl vm                            // (MADDED, behind what `tabent` ran: TOPRE)
        bl tabent
        tst x23, #0x7ff
        b.ne 2b
        bl vm
        tst x23, #0x1ffff
        b.ne 1b
        // The table for P-256: window i has (j + 1) 16^i G for j = 0 .. 15, as (x, y, 1) times
        // R. One row is: 16 times the sum so far to the table, and 16^i G added to it (the
        // first time that is a doubling, the last time it is left out).
        add x20, x28, #FP256
        add x0, x21, #V_X
        add x1, x27, #REGC - robase      // X, Y, Z = G (as fractions, as above)
        mov x2, #96
        bl copy
3:      bl tabent
4:      bl vm                            // (PFIRST, behind what `tabent` ran: TOAFF: the
        bl tabent                        // first of a row is what the others add)
        add x19, x27, #X_MADD256 - robase
        tst x23, #0x7ff
        b.ne 4b
        tst x23, #0x1ffff
        b.ne 3b
        b ecout

// tabent (boot): the point in X.. as an entry of its curve's table (T0-T3: 96 bytes that
// count) to x23, which moves on 128 bytes. x19 = behind the program that made it (TOPRE,
// TOAFF: where `inv` leaves off in their fields); clobbers x22, x29 and what `inv` does.
tabent: mov x29, x30
        add x19, x27, #X_ZT - robase
        bl vm                            // T0 = T1 = Z,
        bl inv                           // T1 = 1 / Z,
        bl vm
        add x1, x21, #V_T0
        ld1 {v0.16b-v3.16b}, [x1], #64
        st1 {v0.16b-v3.16b}, [x23], #64
        ld1 {v0.16b-v3.16b}, [x1]
        st1 {v0.16b-v3.16b}, [x23], #64
        ret x29

// ecin, ecout: what `xdh`, `sign`, `stock` and `ecinit` begin with (x16 = their x30) and
// end by: x19-x23 are kept, x21 = REGS. `ecout` leaves the flags alone.
ecin:   stp x19, x20, [sp, #-48]!
        stp x21, x22, [sp, #16]
        stp x23, x16, [sp, #32]
        add x21, x28, #REGS
        ret
ecout:  ldp x21, x22, [sp, #16]
        ldp x23, x30, [sp, #32]
        ldp x19, x20, [sp], #48
        ret
