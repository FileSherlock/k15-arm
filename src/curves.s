// curves.s: `xdh`, `freeze`, `sign`, `rand`, `stock`, `comb`, `vm` (`fmul`,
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
// `stock` runs programs on other memory), x22, x23, x29 = what the routine at hand keeps
// across `vm`. The five that are called from elsewhere, `xdh`, `sign`, `stock`, `rand` and
// `ecinit`, keep x19-x23; x0-x17, x29, v0-v14 and the flags are scratch, v16-v31 are never
// touched.
.if (POOL & 0x3fff) | (TABE & 0x1ffff) | (TABP - TABE - 0x20000) | (POOL - TABP - 0x20000)
  .error "curves.s counts on where these are (`comb`, `stock`)"
.endif
.if (NPOOL - 64) | (F_M - 32) | (FP256 - REGS - 512) | (FP256 ^ FN256 ^ 0x60)
  .error "curves.s counts on where these are (`comb`, `stock`, `inv`)"
.endif
.if ((FP256 | FN256) & 0x80) | (~F25519 & 0x80) | (FP256 & 0x20) | (~FN256 & 0x20)
  .error "`fred`, `fmont` and `inv` tell the fields by bits 7 and 5 of where they are"
.endif

// xdh: our X25519 key share for the secret E (clamped as in RFC 7748: a multiple of 8, so
// every point of small order makes R_X = 0) to x0 (which moves on 32 bytes), and R_X = the
// secret we share with the client whose key share is at x1. eq: that secret is zero, and
// the share to be refused; ne: it is not.
// Our share is E times the base point: 64 additions from the table TABE. The secret is E
// times the client's point: the ladder. Both end in a division, which they share.
xdh:    mov x16, x30
        bl ecin
        str x0, [sp, #-16]!
        ldp q0, q1, [x1]
        stp q0, q1, [x21, #V_C]          // C = the client's u (C is not used otherwise
        ldrb w6, [x21, #V_C + 31]        // here), which has 255 bits (RFC 7748)
        and w6, w6, #0x7f
        strb w6, [x21, #V_C + 31]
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
        add x19, x27, #X_MADDED - robase
        bl comb
        bl vm                            // KEYINIT (behind MADDED): our share as E1 / E2; the
        mov w22, #254                    // ladder, from the top bit down. Its two points, X Y
1:      lsr w6, w22, #3                  // and Z T, change places when a bit differs from the
                                         // one before it (bit 255 is 0, and so is bit 0: no
                                         // change after the last).
        ldrh w6, [x20, x6]               // (the byte the bit is in, and the next)
        eor w6, w6, w6, lsr #1
        and w7, w22, #7
        lsr w6, w6, w7
        sbfx x6, x6, #0, #1              // all ones: they change places
        dup v2.2d, x6
        add x7, x21, #V_X
3:      ldr q0, [x7]                     // (16 bytes at a time)
        ldr q3, [x7, #64]
        ldr q5, [x7, #64]                // (read twice: what each becomes is of the other)
        bit v3.16b, v0.16b, v2.16b
        bit v0.16b, v5.16b, v2.16b
        str q3, [x7, #64]
        str q0, [x7], #16
        tbnz x7, #6, 3b                  // (X Y are the upper half of 128 bytes at a multiple of that)
        add x19, x27, #X_STEP25519 - robase
        bl vm
        tst w22, #63                     // (Every 64 steps the card is seen to: this takes
        b.ne 4f                          // long, and its own ring is small.)
        bl bdrain
4:      subs w22, w22, #1
        b.pl 1b
        bl vm                            // XPRE (behind STEP25519): T0 = the denominators' product,
        bl inv
        add x19, x27, #X_XPOST - robase
        bl vm                            // E1 = our share, X = the secret
        add x1, x21, #V_X
        mov x0, x1
        bl freeze                        // (the secret where it is)
        orr x10, x4, x5
        orr x6, x6, x7
        orr x10, x10, x6
        ldr x0, [sp], #16
        add x1, x21, #V_E1
        bl freeze
        cmp x10, #0
        b ecout

// freeze: the number at x1 (four limbs, below 2^256) mod 2^255 - 19 to x0, which moves on 32
// bytes, and to x4-x7 (clobbers x8, x9). Bit 255 is worth 19; with 19 more, the sum is the
// answer plus 2^255 if the number was 2^255 - 19 or more, and the answer plus 19 if not.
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
        stp x4, x5, [x0], #16
        stp x6, x7, [x0], #16
        ret

// sign: an ECDSA signature of the 32-byte hash at x1 under our key: r to R_X, s = (hash +
// r d) / k to R_Y, both canonical (four limbs). The half that needs no hash, x(k G) and
// 1 / k for a fresh random nonce k, is taken from a stock that `stock` makes: each is used
// once (POOLN says how many are left, and has let go of this one before it is looked at).
sign:   mov x16, x30
        bl ecin
        ldp q0, q1, [x1]                 // C (2 d, which boot alone needs) = the hash as a
        rev64 v0.16b, v0.16b             // number: its bytes the other way round
        rev64 v1.16b, v1.16b
        ext v0.16b, v0.16b, v0.16b, #8
        ext v1.16b, v1.16b, v1.16b, #8
        stp q1, q0, [x21, #V_C]
0:      ldr w23, [x28, #POOLN]
        adr x30, 0b                      // (`stock` returns to look again)
        cbz w23, stock
        sub w23, w23, #1
        str w23, [x28, #POOLN]
        add x1, x28, #POOL
        add x1, x1, x23, lsl #7
        add x0, x21, #V_T1               // T1 = X of k G, T2 = 1 / Z, T3 = R^2 / k
        mov x2, #96
        bl copy
        add x20, x28, #FP256
        add x19, x27, #X_FIN - robase
        bl vm                            // X = r
        add x20, x20, #FSIZE
        bl vm                            // SIGN (behind FIN): Y = s, mod n
        b ecout

// hrand: x2 times 64 random bits to x0 (which moves on), from the machine's generator (RNDR;
// on a Pi the RNG200, as Linux's iproc-rng200.c asks it). Clobbers x4-x6; x2 = 0 after.
// Each is compared with the one before it. A generator that says the same twice is stuck,
// and then this is the machine's end: every nonce would be the same, which gives the key
// away. (That it says it succeeded proves nothing. The first is compared with zero, which
// is what a generator stuck there would say.)
// rand: the same from where every secret there is but the key in the image comes from.
// Without DRBG that is `hrand` itself. With it (a Pi, whose RNG200 makes some hundred
// thousand bits a second: at 768 a handshake, and one generator for four processors, it was
// what set the rate; make DRBG=0 to measure against, DRBG=1 on virt for the tests) it is
// this processor's own generator: 128 bits (RS) into which `seed` mixes the machine's, when
// the processor starts and with every NPOOL nonces after (`stock`), so a machine whose
// generator gets stuck still ends. A draw is the low half of AES(RS) under `prf`'s key, which
// is the machine's bits too and nobody's to see; then RS = RS ^ AES(RS), which has no way
// back: who reads RS later learns nothing of the draws before. (But for a draw that was
// told, the ServerHello's random: that one gives half of the RS before it, and the rest is
// 2^64 tries. So what is told is drawn after what is not: `handshake` draws E first.)
// Clobbers x4-x6, x9, v0-v7. With DRBG `hrand` adds its bits to what is at x0 (the BSS's
// zeros, or RS), and does not put them there.
.if DRBG
// seed: RS = RS ^ 128 bits of the machine's generator. Clobbers x0, x4-x6; x2 = 0 after.
seed:   add x0, x28, #RS
        mov x2, #2
.else
rand:
.endif
hrand:
.if VIRT && !HZ
        mrs x4, s3_3_c2_c4_0             // RNDR (eq: it has none just now)
        b.eq hrand
.else
        add x5, x26, #RNGL               // One generator for all the processors: it is ours
1:      ldaxr w6, [x5]                   // for a draw (RNGL: taken and given back as TXLOCK
        cbnz w6, 1b                      // is: `txbuf`, `txgo`. What the one before us took is
        stlxr w6, w26, [x5]              // gone when we look, and no two get the same bits,
        cbnz w6, 1b                      // which as nonces would give the key away)
  .if HZ
        vdraw                            // (vpci.s: virtio-rng's buffer)
  .else
        li w5, RNG200
2:      ldr w6, [x5, #0x24]              // RNG_FIFO_COUNT: until it
        tst w6, #0xfe                    // holds two words (its low 8 bits are the count),
        b.eq 2b
        ldr w4, [x5, #0x20]              // RNG_FIFO_DATA: which a read takes out; the two
        ldr w6, [x5, #0x20]              // are a draw
        bfi x4, x6, #32, #32
  .endif
        add x5, x26, #RNGL
        stlr wzr, [x5]
.endif
        ldr x5, [x28, #RLAST]
        cmp x4, x5
        b.eq reset
        str x4, [x28, #RLAST]
.if DRBG
        ldr x5, [x0]                     // (added to what is there: zeros, or RS as it is: a
        eor x4, x4, x5                   // generator that has got worse takes nothing away)
.endif
        str x4, [x0], #8
        subs x2, x2, #1
        b.ne hrand
        ret
.if DRBG
rand:   mov x6, x30
1:      ldr q7, [x28, #RS]
        mov v0.16b, v7.16b
        add x9, x28, #HKS
        bl aesr                          // (keeps x6 and v7)
        eor v7.16b, v7.16b, v0.16b
        str q7, [x28, #RS]
        str d0, [x0], #8
        subs x2, x2, #1
        b.ne 1b
        ret x6
.endif

// stock: one step towards the next NPOOL nonces k with their x(k G) and R^2 / k: either one
// more k and its k G, or, when all are there, the divisions: two for all of them.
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
        bl bdrain                        // (a step takes long: the card is seen to before each)
        add x23, x28, #POOL
        add x20, x28, #FN256
        ldr w22, [x28, #POOLFILL]
        tbnz w22, #13, 1f                // (NPOOL of 128 bytes: 2^13)
        add w6, w22, #128
        str w6, [x28, #POOLFILL]
        add x0, x21, #V_T
        mov x2, #4
        bl rand                          // T = k
        add x21, x21, #V_T               // (registers from T: 0 = k, 7 = KD, 10 = KOFFV)
        add x19, x27, #X_FILLK - robase
        bl vm                            // KD = k - KOFFV mod n
        sub x20, x20, #FSIZE
        sub x21, x21, #V_T
        add x0, x21, #V_X
        sub x1, x23, #POOL - TABP - (63 * 16 + 7) * 128
        mov x2, #96
        bl copy                          // X Y Z = 2^255 G
        sub x23, x23, #POOL - TABP
        bl comb                          // (MADD256, behind FILLK; x23 = POOL after)
        add x0, x23, x22
        add x1, x21, #V_X
        mov x2, #128
        bl copy
        b ecout
// The divisions (Montgomery's trick), the Z in p and then the k in n: x23 moves on 32 bytes;
// then each of the NPOOL numbers at x23 + 32 + 128 i becomes what `inv` makes of it, 32
// bytes below where it was, with one `inv` for all: of their product. Before each number
// the product of those before it is made; then, from the last one down, the inverse of the
// product so far times the product before is that one's inverse, and times the number
// itself the inverse of the product before, which takes the number's place. Before the
// first, the product is whatever is there, which is not 0 in the field: an Y of a point of
// P-256 (none has y = 0), and then what the first pass left in a Z's place (1 / that Y, as
// a number: it is n with a chance of 2^-256). (The registers lie where the numbers do: 0 =
// the product before a number, 1 = the number, 4 = the product with it, 5 = the number
// after it.)
1:      eor x20, x20, #FP256 ^ FN256     // (n to p, then p to n)
        add x23, x23, #32
2:      mov x21, x23
        add x19, x27, #X_BFW - robase
        bl vm
        add x23, x23, #128
        tbz x23, #13, 2b                 // (NPOOL of them: 8 KiB from a multiple of 16 KiB)
        ldp q0, q1, [x23]
        stp q0, q1, [x23, #32]
        sub x21, x23, #V_T0              // (T0 = the product of all, T1 = the same, behind it)
        bl inv
3:      sub x23, x23, #128
        mov x21, x23
        add x19, x27, #X_BBW - robase
        bl vm
        tst x23, #(NPOOL - 1) * 128
        b.ne 3b
        tbz x20, #5, 1b                  // (p done: n next)
.if DRBG
        bl seed                          // (and this processor's generator begins anew)
.endif
        mov w4, #NPOOL
        stp w4, wzr, [x28, #POOLN]       // (and POOLFILL = 0)
        b ecout

// comb: to the point in X.. are added, for i = 0 .. 63, entry number (nibble i of the
// field's scalar: E, KD) of the 16 entries of window i of the table at x23 (TABE, TABP),
// each as the program at x19 adds one (MADDED, MADD256; x19 is behind it after). Clobbers
// x23, v0-v14 and what `vm` does. Of a window all 16 entries are read, and of each one
// every byte is taken or left (by a mask that is all zeros for the one wanted): which one it
// was shows neither in time nor in what the cache holds. An entry is 128 bytes, of which 96
// count; a table is 128 KiB from a multiple of that: where x23 is says which window it is.
comb:   stp x30, x19, [sp, #-16]!        // (as `vm` keeps x30, and the program behind it)
        movi v1.16b, #0xf0
1:      ldr x19, [sp, #8]
        ubfx x8, x23, #12, #5            // i / 2: the byte the nibble is in,
        ldrb w3, [x20, x8]
        dup v0.16b, w3                   // how many entries until the one wanted: a byte's low
        mvn v1.16b, v1.16b               // four bits, or its high four for an odd i
2:      cmtst v2.16b, v0.16b, v1.16b     // (zeros in v2: this one)
        add v0.16b, v0.16b, v1.16b       // (15, or 15 times 16: one less in those four)
        ld1 {v3.16b-v6.16b}, [x23], #64
        ldp q7, q8, [x23], #64
        bif v9.16b, v3.16b, v2.16b
        bif v10.16b, v4.16b, v2.16b
        bif v11.16b, v5.16b, v2.16b
        bif v12.16b, v6.16b, v2.16b
        bif v13.16b, v7.16b, v2.16b
        bif v14.16b, v8.16b, v2.16b
        tst x23, #0x7ff
        b.ne 2b
        st1 {v9.16b-v12.16b}, [x21]      // E0-E2 = the entry
        stp q13, q14, [x21, #64]
        bl vm
        tst x23, #0x1ffff
        b.ne 1b
        b vmret

fmul1:  ldp x9, x10, [x1, #16]           // (`fmul`, a factor of one limb: one row, and
        mov x11, x2                      // above it 0: the factor's other limbs)
        b fred

// vm: run the program at x19 in the field at x20 on the registers at x21. x19 = behind the
// program after; clobbers x0-x17 and the flags, and nothing else (its x30 waits on the
// stack). A program is 2 bytes an operation, a << 4 | b, then op << 4 | dst (tools/ecgen.py):
// op 4 is the product a b (| 1: a has one limb), else op is 0 for a + b and 8
// for a - b; | 2 ends a program.
vm:     str x30, [sp, #-16]!
vmop:   ldrh w17, [x19], #2              // (w17: the operation, until the next)
        ubfx x0, x17, #8, #4
        add x0, x21, x0, lsl #5          // dst
        ubfx x1, x17, #4, #4
        add x1, x21, x1, lsl #5          // a
        and x2, x17, #15
        add x2, x21, x2, lsl #5          // b
        tbz w17, #14, fas
        // falls through

// fmul: the four limbs at x0 = those at x1 times those at x2 in the field at x20: mod 2^255
// - 19, or divided by 2^256 mod M for the Montgomery fields; below 2^256 either way. The
// product, eight limbs in x4-x11, is the four limbs at x2 (x12-x15) times each limb at x1,
// a row a limb further up each time (`frow`): one row if the number at x1 has one limb (w17's
// bit 12).
// frow ai, s0-s3, d0-d4: d0-d4 = s0-s3 + ai times x12-x15 (clobbers x16; a dN may be sN,
// or s(N-1), which the step before it has read). d0 = xzr: ai is such that d0 would be 0
// (`fmont`), so it carries if s0 is not 0.
.macro frow ai, s0, s1, s2, s3, d0, d1, d2, d3, d4
  .ifc \d0, xzr
        cmp \s0, #1
  .else
        mul x16, \ai, x12
        adds \d0, \s0, x16
  .endif
        mul x16, \ai, x13
        adcs \d1, \s1, x16
        mul x16, \ai, x14
        adcs \d2, \s2, x16
        mul x16, \ai, x15
        adcs \d3, \s3, x16
        cset \d4, cs
        umulh x16, \ai, x12
        adds \d1, \d1, x16
        umulh x16, \ai, x13
        adcs \d2, \d2, x16
        umulh x16, \ai, x14
        adcs \d3, \d3, x16
        umulh x16, \ai, x15
        adc \d4, \d4, x16
.endm
fmul:   ldp x12, x13, [x2]
        ldp x14, x15, [x2, #16]
        ldp x10, x2, [x1]
        mul x4, x10, x12                 // (the first row: the product alone)
        umulh x5, x10, x12
        mul x16, x10, x13
        umulh x6, x10, x13
        adds x5, x5, x16
        mul x16, x10, x14
        umulh x7, x10, x14
        adcs x6, x6, x16
        mul x16, x10, x15
        umulh x8, x10, x15
        adcs x7, x7, x16
        adc x8, x8, xzr
        tbnz w17, #12, fmul1
        frow x2, x5, x6, x7, x8, x5, x6, x7, x8, x9
        ldp x3, x2, [x1, #16]
        frow x3, x6, x7, x8, x9, x6, x7, x8, x9, x10
        frow x2, x7, x8, x9, x10, x7, x8, x9, x10, x11
        // falls through

// fred: the eight limbs x4-x11, reduced, to x0.
fred:   tbz x20, #7, fmont               // (F25519: the field with bit 7 set, at the top)
        mov w1, #38                      // 2^255 - 19: what is above 2^256 counts 38 times,
        mul x16, x8, x1
        umulh x8, x8, x1
        adds x4, x4, x16
        mul x16, x9, x1
        umulh x9, x9, x1
        adcs x5, x5, x16
        mul x16, x10, x1
        umulh x10, x10, x1
        adcs x6, x6, x16
        mul x16, x11, x1
        umulh x11, x11, x1
        adcs x7, x7, x16
        adc x11, x11, xzr
        adds x5, x5, x8
        adcs x6, x6, x9
        adcs x7, x7, x10
        adc x11, x11, xzr
        mul x11, x11, x1                 // and so does what that brought above it (38 at most),
        adds x4, x4, x11
        adcs x5, x5, xzr
        adcs x6, x6, xzr
        adcs x7, x7, xzr
        csel x16, x1, xzr, cs            // and the last carry (the number below it is small
        add x4, x4, x16                  // now: the lowest limb takes 38 more)
        // falls through
fput:   stp x4, x5, [x0]
        stp x6, x7, [x0, #16]
        tbz w17, #13, vmop
vmret:  ldr x30, [sp], #16
        ret

// fas: the four limbs at x0 = those at x1 + those at x2, or minus them if bit 15 of w17 is
// set, in the field at x20: weakly reduced, as its operands are. If the sum left 2^256, M is
// taken off (`ffixa`), and once more if that was not enough, which shows in the carry of
// that correction (ec.py: it can take two); if the difference went below 0, M is added
// (`ffixs`), and once more if that was not enough: if the sum did not leave 2^256.
fas:    ldp x4, x5, [x1]
        ldp x6, x7, [x1, #16]
        ldp x8, x9, [x2]
        ldp x10, x11, [x2, #16]
        ldp x12, x13, [x20, #F_M]
        ldp x14, x15, [x20, #F_M + 16]
        tbnz w17, #15, 1f
        bl ffixa
        bl ffix
        b fput
1:      subs x4, x4, x8
        sbcs x5, x5, x9
        sbcs x6, x6, x10
        sbcs x7, x7, x11
        bl ffixs
        adr x30, fput                    // (the second time on into `fput`)
        // falls through

// ffixs: if the carry is clear (a borrow), M (x12-x15) is added to x4-x7, and the carry is
// that sum's; if it is set, 2^256 - 1 is, and the carry, which leaves them as they are and
// the carry set. ffix: if the carry is set, 2^256 - M is added (M's limbs the other way
// round, and the carry: 1 more), and the carry is that sum's; if it is clear, nothing, and
// it stays clear. ffixa: x8-x11 are added to x4-x7 first, then `ffix`. All clobber x8-x11.
// (`fmont` lies between ffixs and ffixa, and runs on into ffixa.)
ffixs:  csinv x8, x12, xzr, cc
        csinv x9, x13, xzr, cc
        csinv x10, x14, xzr, cc
        csinv x11, x15, xzr, cc
        b 4f

// Montgomery: four times, the multiple of M that makes the lowest limb zero is added, and
// that limb dropped. The four limbs stay below 2^256 after a round (they were, the multiple
// is below 2^64 M, and 2^256 - M is more than 2^192), so the rounds are done on the low half
// alone, and the high half is added at the end (`ffixa`): below 2^256 + M, and then 2^256.
fmont:  ldp x12, x13, [x20, #F_M]
        ldp x14, x15, [x20, #F_M + 16]
        ldr x1, [x20, #F_INV]            // (-1/M: of n alone, `ecinit`)
        mov x3, #-4
1:      tbz x20, #5, 2f                  // (FN256: bit 5 set) n: m is the lowest limb times
        mul x2, x4, x1                   // -1/M, and a row of M times m, a limb down (the
        frow x2, x4, x5, x6, x7, xzr, x4, x5, x6, x7  // lowest limb's sum is 0)
        b 3f
        // p of P-256, where -1/M is 1: the multiple is the lowest limb's, m. M is 2^256 -
        // 2^224 + 2^192 + 2^96 - 1, so with the limb it cancels m M comes to m 2^32 from the
        // second limb on, m (1 - 2^32) from the fourth on and m above it: shifts, no
        // multiplication.
2:      mov x16, x4
        lsr x2, x4, #32
        adds x4, x5, x16, lsl #32
        adcs x5, x6, x2
        adcs x6, x7, x16
        adc x7, x16, xzr
        subs x6, x6, x16, lsl #32
        sbc x7, x7, x2
3:      add x3, x3, #1
        cbnz x3, 1b
        adr x30, fput                    // (`ffixa` returns there)
        // falls through
ffixa:  adds x4, x4, x8
        adcs x5, x5, x9
        adcs x6, x6, x10
        adcs x7, x7, x11
ffix:   csinv x8, xzr, x12, cc
        csinv x9, xzr, x13, cc
        csinv x10, xzr, x14, cc
        csinv x11, xzr, x15, cc
4:      adcs x4, x4, x8
        adcs x5, x5, x9
        adcs x6, x6, x10
        adcs x7, x7, x11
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
        mov w23, #257
        add x22, x27, #X_ISQ - robase
        tbz x20, #7, 1f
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

// tabent (boot): the point in X.. as an entry of its curve's table (T1-T3, and 32 bytes
// that do not count) to x23, which moves on 128 bytes. x19 = behind the program that made it
// (TOPRE, TOAFF: where `inv` leaves off in their fields); clobbers x22, x29 and what `inv`
// does.
tabent: mov x29, x30
        add x19, x27, #X_ZT - robase
        bl vm                            // T0 = T1 = Z,
        bl inv                           // T1 = 1 / Z,
        bl vm
        add x1, x21, #V_T1
        ld1 {v0.16b-v3.16b}, [x1], #64
        st1 {v0.16b-v3.16b}, [x23], #64
        ld1 {v0.16b-v3.16b}, [x1]
        st1 {v0.16b-v3.16b}, [x23], #64
        ret x29

// ecinit (boot): the three fields, the constant registers and the two tables.
// A field is: its scalar (the number whose nibbles `comb` looks up: KD, E; or KOFFV) | M |
// -1/M mod 2^64, for n alone (`fmont`: p's is 1; 2^255 - 19 is reduced its own way, and
// has M = 2^256 - 38, twice the prime). What was 0 at boot is counted on: the register
// ZERO, the upper limbs of the others.
ecinit: mov x16, x30
        bl ecin
        mov w7, #1
.if !VIRT
        li w5, RNG200                    // the generator on (iproc-rng200.c): RNG_CTRL's
        ldr w6, [x5]                     // field RBGEN (bits 0-12) = 1
        bfi w6, w7, #0, #13
        str w6, [x5]
.endif
        add x0, x28, #FP256
        mov x4, #-1
        lsr x5, x4, #32
        neg x6, x5
        stp x4, x5, [x0, #F_M]           // p of P-256: 2^64 - 1, 2^32 - 1, 0, 2^64 - 2^32 + 1
        stp xzr, x6, [x0, #F_M + 16]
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
        li w5, 121666
        str x5, [x21, #V_A24]
        str x5, [x21, #V_T0]             // T0 = A24 = 121666,
        add x0, x21, #V_X                // X, Y, Z = the base point of edwards25519 (EB, as
        mov x2, #96                      // fractions: what lies behind it is their Z),
        bl copy
        add x1, x27, #DESC - robase + D_KEY // and D = our key (times R mod n): the image's,
        ldp q0, q1, [x1]                 // behind the descriptor
        stp q0, q1, [x21, #V_D]
        add x20, x28, #F25519
        bl inv
        add x19, x27, #X_CPOST - robase
        bl vm                            // C = 2 d of edwards25519 (d = -121665 / 121666)
        // The table for edwards25519: window i has j 16^i B for j = 0 .. 15, as
        // (y + x, y - x, 2 d x y). One row is: the point 16^i B as such an entry in E0-E2,
        // then 16 times: the sum so far to the table, and that point added to it.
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
        // falls through

// ecout, ecin: what `xdh`, `sign`, `stock` and `ecinit` end by and begin with (x16 = their
// x30): x19-x23 are kept, x21 = REGS. `ecout` leaves the flags alone.
ecout:  ldp x21, x22, [sp, #16]
        ldp x23, x30, [sp, #32]
        ldp x19, x20, [sp], #48
        ret
ecin:   stp x19, x20, [sp, #-48]!
        stp x21, x22, [sp, #16]
        stp x23, x16, [sp, #32]
        add x21, x28, #REGS
        ret
