// setup.s: `shaconst`, `setup`, `tables`, `secrets` — what is left to do between the boot
// code and the first frame: the constants of SHA-256, AES and the curves, the table space
// divided, the clock's divisor, the card, what every key schedule starts with, the key of
// `prf` (port of ../k15/src/setup.asm, of start.asm's division of the table space and of
// os.asm's `shaconst`).

// (What is stored here as a pair lies in os.s as a pair; a TLS bucket is 2 KiB.)
.if (S_ES - S_EH - 32) | (TMF - OOBASE - 8) | (HSP - TMT - 8) | (MYRING - TQB - 8) | (CNTDIV - HSMASK - 8) | (BUCKET * TSLOT - 2048) | (MAXCPU - 4)
  .error "setup.s takes S_EH | S_ES, OOBASE | TMF, TMT | HSP, TQB | MYRING, HSMASK | CNTDIV for neighbours, a TLS bucket for 2 KiB, MAXCPU for 4"
.endif
.if (KT & 0x7ff) ^ 0x400
  .error "shaconst ends where bit 10 of its pointer turns 0: KT is to be 0x400 mod 0x800"
.endif

// shaconst: the SHA-256 constants from their definition: KT[i] = frac(cbrt(prime i)) * 2^32
// for the first 64 primes (in doubles, y = sqrt(p / y) until y^3 = p), HT[i] =
// frac(sqrt(prime i)) * 2^32 for the first 8. The primes come from the 64th down, so the eight
// that count for HT are the last to be written there. Clobbers x9-x13, d0-d2. At boot it is
// not called: `_start` falls through to it, and it to `setup` (a test build's returns:
// test/drv.s calls it).
shaconst:
        add x12, x28, #KT + 252          // K[63] first
        add x13, x28, #HT
        mov w9, #312
1:      sub w9, w9, #1                   // the next candidate down
        sub w10, w9, #1
2:      udiv w11, w9, w10                // and its divisors from below itself down:
        msub w11, w11, w10, w9
        sub w10, w10, #1
        cbnz w11, 2b                     // the first that divides it is 1 (and w10 = 0 now)
        cbnz w10, 1b                     // if it is a prime
        ucvtf d0, w9                     // p
        fsqrt d1, d0                     // y = sqrt(p): HT's, and where y starts
        fcvtzu x10, d1, #32
        and x11, x12, #0x1c
.ifndef CRYPTO
        eor x11, x11, #4                 // (the state's words lie in swapped pairs: `shablk`)
.endif
        str w10, [x13, x11]
3:      fdiv d2, d0, d1                  // y = sqrt(p / y) until w11 (from that index, 0-28)
        fsqrt d1, d2                     // is 128: 100 to 128 steps, each halving y's distance
        add w11, w11, #1                 // to the root (in logarithms); from the 40th on, its
        tbz w11, #7, 3b                  // 32 bits of fraction are right for all 64 primes
        fcvtzu x10, d1, #32
        str w10, [x12], #-4              // (the low 32 bits: the fraction)
        tbnz x12, #10, 1b                // (until below K[0]: KT is 0x400 mod 0x800)
.if TEST
        ret
.endif
        // falls through

// setup: reached from the boot code (start.s) by way of `shaconst` (SHA-256's constants,
// KT and HT): the MMU is on, x25-x28 and sp are set, the BSS at x28 is zero. x19 = a block
// of 2 MiB for the card's buffers; x20, x21 = the table space's start and end (see
// `tables`). It never returns: it ends in `poll`. (In a test build its parts return, to
// x23: test/drv.s's `tpart`.)
setup:
.ifndef CRYPTO
        bl sboxinit                      // AES's S-box (v16-v31),
.endif
        bl ecinit                        // what the curves need (fields, constants, tables)
        // falls through

// tables: the table space, from x20 up to x21 (2 MiB aligned, 2 MiB at least, not zeroed),
// divided as k15 divides it, and zeroed: all that is in it starts as zero.
//   HSP     n handshake buffers of 1 << HS_SHIFT bytes (the descriptor's): n the largest
//           power of two that the space holds 2^17 bytes for each of (so they get 1/32 of
//           it or less, if HS_SHIFT is 12), below 2^15 (as C_HS, a word, needs: the space
//           lies below 4 GiB); HSMASK = n - 1
//   OOBASE  n places of 2 KiB for early segments
//   TMF     4 n SYNs of late, 128 bytes each; TMMASK = 4 n - 1
//   TMT     the times they came, a dword each
//   TQB     a queue of 4 n connections that wait for an ack, 64 bytes each, and
//   MYRING  behind it a ring of n frames of 2 KiB, with 2 KiB in front that say how far it
//           is (`drain`): both MAXCPU times, RSTEP apart: these are the first processor's,
//           and each of the others has its own (`apgo`)
//   TT      the TLS connections: 1/2^TSHARE of what is left, in buckets of BUCKET slots
//   PT      the connections to port 80: the rest
// With them the clock's divisor: CNTDIV = CNTFRQ_EL0 / 2048. Clobbers x0-x3, x20.
// (make CAP=n: no more than n slots in each table, to test full ones.)
.macro cap
  .ifdef CAP
        mov x3, #CAP / BUCKET
        cmp x1, x3
        csel x1, x1, x3, lo
  .endif
.endm
tables: sub x1, x21, x20                 // x2 = 4 n: the space's top bit >> 15 (n x 2^17
        clz x1, x1                       // bytes fit, and twice as many would not)
        mov x2, #1 << 48
        lsr x2, x2, x1
        sub w1, w2, #1
        str w1, [x28, #TMMASK]
        lsr w3, w1, #2                   // (HSMASK: n - 1)
        ldrb w0, [x27, #DESC - robase + D_HS_SHIFT]
        lsl x0, x2, x0
        add x0, x20, x0, lsr #2          // (n << HS_SHIFT: x2 is 4 n)
        add x1, x0, x2, lsl #9
        stp x0, x1, [x28, #OOBASE]       // (and TMF)
        add x1, x1, x2, lsl #7
        stp x1, x20, [x28, #TMT]         // (and HSP)
        add x1, x1, x2, lsl #2
        mrs x0, cntfrq_el0
        lsr x0, x0, #11
        stp x3, x0, [x28, #HSMASK]       // (a qword: the zeros behind it are `ringn`'s; and CNTDIV)
        add x0, x1, x2, lsl #6
        stp x1, x0, [x28, #TQB]          // (and MYRING)
        add x3, x2, x2, lsl #3           // RSTEP = 4 n * 64 + (n + 1) * 2048
        lsl x3, x3, #6
        add x3, x3, #2048
        str w3, [x28, #RSTEP]
        add x0, x1, x3, lsl #2           // x0 = where the tables start. What they have:
        sub x1, x21, x0
        lsr x1, x1, #TSHARE + 11         // for TLS a share of that memory, in buckets (of
        cap                              // BUCKET * TSLOT = 2048 bytes),
        stp x0, x1, [x28, #TT]
        add x0, x0, x1, lsl #11
        sub x1, x21, x0                  // and for port 80 the rest
        mov w3, #BUCKET * PSLOT
        udiv x1, x1, x3
        cap
        .purgem cap
        stp x0, x1, [x28, #PT]
2:      stp xzr, xzr, [x20], #16
        cmp x20, x21
        b.lo 2b
.if TEST
        ret x23
.endif
.ifndef OURIP
        bl clock                         // (no address yet: it is time to ask for one, `dhask`)
        str w4, [x26, #DHT]
.endif
.ifdef LIFE
        bl clock                         // (make LIFE=n: when we booted)
        ldr w0, [x28, #TNOW]
        str w0, [x28, #BORN]
.endif
        bl nicinit                       // The card, with its block, x19 (now: x19 is where
                                         // sha.s has the secret; a frame that comes meanwhile
                                         // waits)
        // falls through

// secrets: the key of `prf`, the keyed hash that places connections and makes cookies, and
// what every key schedule starts with, in SLOTS (where S_Z is zeros, as all of the BSS was).
// Clobbers x19, and what a call may.
secrets:
        add x0, x28, #HKS
        mov x2, #22
        bl hrand                         // HKS = 22 x 64 random bits: `prf`'s eleven round keys
.if DRBG
        bl seed                          // (and with that key the first processor's generator: `rand`)
.endif
        add x19, x28, #SLOTS + 128 + S_Z
        add x0, x19, #S_EH - S_Z
        bl sha256                        // S_EH = SHA-256("") (x2 = 0: `hrand` leaves it so)
        mov x1, x19
        bl hm32                          // S_ES = HMAC(0, 0): the early secret of no PSK
        add x1, x27, #L_DER - robase
        sub x3, x0, #S_ES + 32 - S_EH
        sub x19, x0, #32
        add x0, x0, #S_D1 - S_ES - 32
        bl expand                        // S_D1 = what the handshake secret is derived from
.if TEST
        ret x23
.endif
        // falls through to poll.s, the next of .text: `cpus` (the other processors), then `poll`
