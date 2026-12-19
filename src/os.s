// os.s: bare-metal AArch64 HTTPS OS (port of ../k15/src/os.asm).
// One compilation unit: shared equates, subsystem includes in image order, then read-only
// constants behind `codend` (moved to a 2 MiB boundary at boot; .text holds instructions only).
//
// Fixed global registers:
//   x28 = this processor's BSS base (2 MiB aligned; scalars at 0x00..0xff, scratch < 0x1000)
//   x27 = read-only data base (`robase`, moved above code at boot)
//   x26 = shared state across processors (TXLOCK..NCPUA, 64 bytes)
//   x25 = FR, this processor's current Ethernet frame buffer (or a frame where it lies in
//         the processor's ring: `ringn`); the frame's length is the dword in front (P_LEN)
//   x24 = current connection slot (PSLOT=24 on port 80, TSLOT=128 on port 443)
//
// Conventions (every routine's header says what it takes, gives and clobbers; where it
// says nothing else, this holds):
//   x0-x17, x29, v0-v15, the flags: scratch: a call may change them.
//   x19-x23: kept by every routine (one that uses them saves and restores them).
//   x30: a routine that calls saves it (the stack, or a register its callees keep).
//   v16-v31: the AES S-box (`sboxinit`), loaded at boot and never changed: nobody's scratch.
//            (make CRYPTO=1: there is none, and nobody uses them but `shablk`: v16.)
//   sp: 16-aligned at calls; SCTLR_EL2.SA = 0 (`shablk` walks it in steps of 4).
//   Results in flags are said as ARM conditions (eq/ne, cs/cc), not as x86's CF and ZF.
//   Where a routine has the interface of its x86 original, the registers are:
//     rdi -> x0, rsi -> x1, rcx -> x2, rdx -> x3, rax -> x4, rbx -> x19 (where it is the
//     frame's base, 0, there: x25), rbp -> x20 (where it is a connection's slot: x24).
//   Addresses: `add x, x27, #LABEL - robase` (read-only data), `add x, x28, #EQU` (BSS).
//
// An IPv4 address of the image's own (OURIP: a variant whose descriptor has it), or without
// one a DHCP server's (dhcp.s); IPv6 for a variant whose descriptor has an address for it as
// well (OURIP6: ip6.s).
// Up to MAXCPU processors (poll.s): what is each one's own is relative to x28, what they
// share to x26 (and the tables, the card's queues, the rings: by atomic steps, see there).

.include "plat.inc"

// TESTOPTS: 1 if this is a system for tests: TEST=1, or any of the options a test says
// (make CAP=, TSHARE=, IDLE=, RACE=, BIGSH=, KEYLIFE=, WIN=, DHMAX=, LIFE=, NAPQ=, DRBG=: said here, before
// the options below get their defaults). SYSID says so (VFLAGS bit 6), and no system
// k15-studio ships may (make systems; k15's tools/mkimage.py shipped).
.set TESTOPTS, TEST
.irp o, CAP, TSHARE, IDLE, RACE, BIGSH, KEYLIFE, WIN, DHMAX, LIFE, NAPQ, DRBG
  .ifdef \o
    .set TESTOPTS, 1
  .endif
.endr
.ifndef DRBG                    // (a generator of each processor's own, where the machine's is slow:
  .equ DRBG, !VIRT              // the Pi: `rand`, curves.s)
.endif

// The system and the image. What is assembled here is the system (make system:
// $(B)/system.bin): the same bytes for every site, certificate and address, one for each
// variant (PLAT, an address of its own or DHCP: OURIP, IPv6 or none: OURIP6, CRYPTO, ...).
// k15's tools/mkimage.py makes an image of it: behind the system's last byte (DESC, the end of
// its read-only data) it puts the descriptor, the key, the certificate chain and the site,
// all of them read-only data, never executed. The code reads them from x27 at run time:
// `add x, x27, #DESC - robase + D_...` (a number where the code is assembled, as every
// `LABEL - robase` is). The descriptor, version DVER (k15's tools/mkimage.py has the same):
.equ DVER,          1
.equ D_ROLAST,      0           // dword: the image's last qword, from robase (start.s: what moves)
.equ D_BSSOFF,      4           // dword: the first BSS, from BASE: 2 MiB + the data's blocks (start.s)
.equ D_OURIP,       8           // dword: our IPv4 address as a frame has it, loaded little-endian (OURIP; else 0)
.equ D_EECERT_LEN,  12          // dword: EncryptedExtensions + Certificate, as they are sent (k15's CHAIN_LEN)
.equ D_IP6,         16          // 16B:   our IPv6 address, as it is in a packet (OURIP6; else 0)
.equ D_SITE_OFF,    32          // dword: where the site is, from robase (tools/pack.py's site.bin: SITE)
.equ D_SITE_LEN,    36          // dword: the site's bytes (pack.py's site.inc, as all up to A_400)
.equ D_PT_MASK,     40          // dword: the path table's places - 1
.equ D_AT_OFF,      44          // dword: the response table, from SITE
.equ D_P80_OFF,     48          // dword: what port 80 says, from SITE,
.equ D_P80_LEN,     52          // dword: and its length (1 up to OBMAX - 1)
.equ D_OBMAX_DIV_P80, 56        // dword: OBMAX / P80_LEN (`tcp`: as many as there is room for)
.equ D_P80_ROOM,    60          // dword: 4096 - P80_LEN, or 0 where it is longer (`tcp`: answers that wait)
.equ D_A_404,       64          // hword: the response that says there is no such path,
.equ D_A_405,       66          // hword: the one for a method we do not answer,
.equ D_A_400,       68          // hword: the one for a request without a Host line
.equ D_IP6S,        70          // hword: 16 bits that are to TCP's sum what D_IP6 and 26 << 8 are (seg.s)
.equ D_HS_SHIFT,    72          // byte:  a handshake buffer is 1 << HS_SHIFT bytes (12 to 16: the chain
                                //        and 512 bytes more behind HS_FL); 7 zeros behind it
.equ D_KEY,         80          // 32B:   our key d, times R mod n (`ecinit`: the curve register D)
.equ D_EECERT,      112         // EECERT_LEN bytes; then zeros up to 8 bytes; the site, SITE_LEN bytes
// What else k15's tools/mkimage.py takes as known (it checks the site and the chain against it):
// ETAG_AT, ETAG_LEN (pack.py's, in SYSID), OBMAX, CHMAX and the transcript's 64 KiB (below).
.equ ETAG_AT,   33              // where a 304 has its ETag, quotes and all (tools/pack.py)
.equ ETAG_LEN,  18

// --- Frame offsets (relative to x25 = FR) ---
.equ P_ADV,   0                 // how far client's ack moved
.equ P_IP,    26                // client IPv4 address (over IPv6: what `find` puts there for it)
.equ P_PORTS, 34                // client port | our port (wire order)
.equ P_SEQ,   38                // client sequence number (host order in `tcp`)
.equ P_ACK,   42                // client ack (host order in `tcp`)
.equ P_FL,    47                // TCP flags
.equ P_LEN,   -16               // in front of a frame, in FR or in a ring's place: dword, its length
                                // (bits 16 up: which time `tidle` answers a SYN again)
.equ P_WIN,   48                // client window (wire halfword)
.equ P_MORE,  52                // (0: `tcp` clears it with P_EV, and nobody asks)
.equ P_EV,    53                // response events (`tcp.tx`):
.equ E_ACK,   1
.equ E_RTO,   2
.equ E_DUP,   4
.equ E_SENT,  8
.equ E_NEW,   16

// --- Shared cross-processor offsets (relative to x26) ---
.equ MAXCPU,  4
.equ TXLOCK,  0x00              // dword: held from `txbuf` to `txgo` (virtio); the Pi: inside `txgo`
                                // (0x04: free)
.equ MYIP,    0x08              // dword: DHCP IPv4 address (0: none yet)
.equ DHA,     0x0c              // dword: requested IPv4 address (0: any; behind MYIP: dhcp.s)
.equ DHB,     0x10              // dword: DHCP unacked tries (0: we are not asking)
.equ DHT,     0x14              // dword: next DHCP tick (1/2048 s; behind DHB: dhcp.s)
.equ DHX,     0x18              // qword: DHCP transaction id (from `rand`), and behind its four
                                //        bytes what a message has there: seconds asked, flags
                                // (0x20: free, a qword)
.equ RNGL,    0x28              // dword: held while a processor is at the generator all share (`hrand`)
.equ NCPU,    0x2c              // dword: other processors that have taken a number (`apgo`)
.equ NCPUM,   0x30              // dword: processors that take frames - 1 (`cpus`; a mask: `rput`)
.equ NCPUA,   0x34              // dword: processors that take frames (behind NCPUM; 0: not counted yet)
// make MON=1 (mon.s): what port 80 shows of the machine, MONW dwords from NCPUA on, which is
// the first of them: `respond` writes them as they lie, eight hex digits each, over the
// end of its answer. The first processor makes them anew once a second (`mon`).
.equ MONV,    NCPUA             // MONW dwords: processors that take frames,
.equ M_UP,    0x38              //   seconds since the counter began (the machine's last reset),
.equ M_TEMP,  0x3c              //   a Pi: the firmware's temperature, in 1/1000 degrees (0: not said),
.equ M_THR,   0x40              //   and what it says of throttling (bit 0 too little voltage, 1 the clock
                                //   capped, 2 throttled, 3 the soft limit: now; bits 16 to 19: since the start),
.equ M_NAP,   0x44              //   each processor's naps (MAXCPU dwords: MONC as it was that second),
.equ M_HS,    0x54              //   handshakes, requests answered (all processors'),
.equ M_REQ,   0x58
.equ M_LOST,  0x5c              //   frames lost to a full ring
.equ MONW,    (M_LOST + 4 - MONV) / 4
.equ MONPAD,  128               // so many digits has the line they go into (k15's tools/pack.py: MON)
.if MONW * 8 > MONPAD || M_NAP + 4 * MAXCPU != M_HS
  .error "what port 80 shows: more than its line has room for, or the naps are not MAXCPU dwords"
.endif

// --- Per-processor BSS offsets (relative to x28) ---
// Scalars at 0x00..0xff: single-instruction ldrb/ldrh/ldr/ldp/stp off x28.
.equ CPUN,     0x00             // dword: processor index (0..3)
.equ HSNEXT,   0x04             // dword: handshake buffers scanned (`hsnew`)
.equ NOW,      0x08             // byte:  time in 64 s units (C_AGE)
                                // (0x09: free)
.equ SUITE,    0x0c             // dword: 0 if ClientHello offers 13 01, else -1
.equ TT,       0x10             // 16B:   TLS connection table (qword addr, qword buckets)
.equ PT,       0x20             // 16B:   port 80 table (qword addr, qword buckets)
.equ TPOS,     0x30             // qword: transcript hash cursor (`thash`)
.equ CLAIMQ,   0x38             // qword: first 8 bytes of slot `find` chose
.equ RLAST,    0x40             // qword: last `hrand` output (stuck-RNG check)
.equ OOBASE,   0x48             // qword: early-segment places (`oohold`)
.equ TMF,      0x50             // qword: recent SYNs frames (`tnote`)
.equ TMT,      0x58             // qword: recent SYNs times (`tnote`)
.equ HSP,      0x60             // qword: handshake buffers (`hsnew`): the table space's start (`tables`)
.equ POOLN,    0x68             // dword: remaining ECDSA nonces in pool
.equ POOLFILL, 0x6c             // dword: nonce fill progress (128 * count)
.equ TXBLOB,   0x70             // qword: current response pointer (`geom`)
.equ SEGP,     0x78             // qword: current segment data start
.equ TQB,      0x80             // qword: RTO waiting queue (`tarm`)
.equ MYRING,   0x88             // qword: this processor's ring of frames (`rput`, `ringn`; behind TQB: `apgo`)
.equ HSMASK,   0x90             // dword: n - 1 handshake/ring mask; and a dword that stays zero: behind
                                //        MYRING the two are a qword (`ringn`, `rput`)
.equ CNTDIV,   0x98             // qword: CNTFRQ_EL0 >> 11 (ticks per 1/2048 s; behind HSMASK: `tables`)
.equ BORN,     0xa0             // dword: boot tick
.equ THAND,    0xa4             // dword: recent-SYN sweep cursor (`tidle`)
.equ TMMASK,   0xa8             // dword: recent-SYN / timer queue mask (THAND | TMMASK | TNOW: timer.s)
.equ TNOW,     0xac             // dword: current time in 1/2048 s ticks (`clock`)
.equ TLAST,    0xb0             // dword: last SYN resend tick
.equ RSTEP,    0xb4             // dword: how far apart the processors' rings are (and their queues, TQB)
.equ TXM,      0xb8             // dword: segment payload size (`geom`)
.equ TXP,      0xbc             // dword: response bytes per record
.equ TXL,      0xc0             // dword: response total length
.equ TXN,      0xc4             // dword: record count in response
.equ TXEND,    0xc8             // dword: seq number past response end
.equ TXLIM,    0xcc             // dword: seq number allowed by client window
.equ TQH,      0xd0             // dword: RTO queue head
.equ TQT,      0xd4             // dword: RTO queue tail
.equ BIGN,     0xd8             // dword: which of its frames for the card to cut is next, << 16 (TSO: `sendrun`)
.equ TXK,      0xdc             // dword: not 0 = queued frames need kick (virtio.s, vpci.s)

// SHA-256 state within reach of `ldp w` (< 256) and `ldp q` (< 1024) off x28.
.equ SH,       0x00e0           // 32B:  SHA-256 working state (words in swapped pairs: `shablk`)
.equ TSH,      0x0100           // 32B:  transcript SHA-256 state
.equ HT,       0x0120           // 32B:  SHA-256 initial state (computed at boot)
.equ PADB,     0x0148           // 128B: a message's end with its padding (8 past a multiple of 64)
// Small buffers up to 0x0fff: `add x, x28, #OFF` is one instruction (< 4096).
.equ HB,       0x01d0           // 128B: HMAC key pad | message
.equ INFO,     HB + 64          // HKDF info in place for HMAC
.equ HKS,      0x0250           // 176B: `prf` AES round keys (they end where bit 8 turns 1: `aesr`)
.equ SLOTS,    0x0300           // 256B: 8 x 32B TLS key schedule slots
.equ KH,       0x0400           // 64B:  handshake traffic key | iv
.equ KA,       0x0440           // 112B: application traffic keys (server + client)
.equ CVB,      0x04b0           // 144B: CertificateVerify signing buffer
.equ HKO,      0x0540           // 16B:  `prf` output
.equ GX,       0x0550           // 16B:  GHASH: the block being multiplied (`gh1`)
.equ RS,       0x0560           // 16B:  make DRBG=1 (the Pi): this processor's generator (`rand`, `seed`)
.equ RK,       0x0650           // 176B: 11 AES-128 round keys (they end where bit 8 turns 1: `aesr`)
.equ GT,       0x0700           // 256B: GHASH: H x^8k for k = 0..15 (bit 8 of the address is 1 in it: `gh1`)
.equ REGS,     0x0800           // 512B: curve VM 16 x 32B registers (V_...: tools/ecgen.py)
.equ R_X,      REGS + 6 * 32    // 32B:  the shared secret after `xdh`; r after `sign`
.equ R_Y,      REGS + 7 * 32    // 32B:  s after `sign`
.equ F_SC,     0                // a field (`ecinit`): 32B its scalar (`comb`),
.equ F_M,      32               //       32B M (behind the scalar: `inv`),
.equ F_INV,    64               //       8B  -1/M mod 2^64 (0: 2^255 - 19)
.equ FSIZE,    96               //       (and 24B that stay 0: `fmul` reads them)
.equ FP256,    0x0a00           // 96B:  field P-256 p (behind REGS: `stock`)
.equ FN256,    FP256 + FSIZE    // 96B:  field P-256 n
.equ F25519,   FN256 + FSIZE    // 96B:  field 2^255 - 19
.equ KD,       FP256 + F_SC     // 32B:  ECDSA nonce less KOFFV (`stock`)
.equ KOFFV,    FN256 + F_SC     // 32B:  ECDSA comb offset
.equ E,        F25519 + F_SC    // 32B:  X25519 ephemeral secret
.equ KT,       0x0c00           // 256B: SHA-256 K[0..63] (computed at boot; 256-aligned)
.equ SBOX,     0x0d00           // 256B: the AES S-box (computed at boot, then in v16-v31)
.equ WS,       SBOX             // 256B: CRYPTO, in its place: a block's 64 words of SHA-256 (behind KT: `shablk`)
.equ NST,      0x0e00           // 128B: NIC driver state
.equ MAC,      NST + 8          // 6B:   our MAC address
// virtio.s (PLAT=virt): the rest of NST, and what a queue's megabyte holds.
.equ VREG,     NST              // qword: the device's registers (its virtio-mmio slot)
.equ VRX,      NST + 0x10       // qword: the receive queue's megabyte
.equ VRXK,     NST + 0x18       // dword: -N, N its size (a power of two up to 256)
.equ VTX,      NST + 0x30       // qword: the transmit queue's megabyte
.equ VTXK,     NST + 0x38       // dword: -N
.equ VTXB,     NST + 0x40       // qword: its first frame (VTX + Q_BUF)
.equ Q_USED,   0x00000          // used ring: flags, idx, N x (id, length): the device's
.equ Q_AVAIL,  0x00c00          // avail ring: flags, idx, N x id: ours
.equ Q_DESC,   0x01000          // N descriptors of 16 bytes (= Q_BUF >> 7: `txgo`)
.equ Q_BUF,    0x80000          // N x 2 KiB: frame i at Q_BUF + 2048 i, and in front of
.equ Q_HDR,    12               //   it the 12 bytes of the device's header
// A virtio card that cuts a frame of up to 64 KiB into segments and sums them (TSO): then a
// response goes many records to a frame (`sendrun`, `tcp_seg`). PLAT=virt and hz, unless
// make NOTSO=1: where TSO is not defined, the image has nothing of this.
.if VIRT
.ifndef NOTSO
.equ TSO,      NST + 0x28       // byte: bit 3: the card cuts TCP over IPv4, bit 7: over IPv6: the
.endif                          //       bits of a frame's 13th byte that say which it is (`nicinit`;
.endif                          //       an image without IPv6: not 0: it cuts)
.equ DBG,      0x0e80           // 32B:  optional debug counters
.equ MONC,     0x0ea0           // 16B:  make MON=1: this processor's naps, handshakes, requests answered,
                                //       frames lost to a full ring (`count`; `mon` adds them up)
.equ ZERO,     0x0ee0           // 32B:  zeros, never written: the last 16 a round key of 0 (`aess`)
.ifdef CRYPTO                   // (make CRYPTO=1: `aesr` wants its keys to begin 16 bytes below a multiple of 256.
.equ HKS,      0x05f0           // They lie where GX, RK and GT are without it: the three it has no use for.)
.equ RK,       0x06f0
.else
.if (RK + 176) & 0x1ff != 0x100 || (HKS + 176) & 0x1ff != 0x100 || (ZERO + 32) & 0x1ff != 0x100 || GT & 0x1ff != 0x100
  .error "RK, HKS and ZERO end at an odd multiple of 256, GT starts at one (aesgcm.s)"
.endif
.endif
.equ SHARED,   0x0f00           // 64B:  what the processors share (x26), in the first one's BSS

// Page-aligned buffers: `add x, x28, #(OFF >> 12), lsl #12` is one instruction.
.equ TXF,      0x02000          // 2 KiB: the Pi's: where this processor builds a frame to send (genet.s: `txbuf`)
.equ FR_OFF,   0x04000          // 2 KiB: this processor's FR buffer (x25)
.equ RXLEN,    FR_OFF + P_LEN   // dword: the length of the frame in FR, where a frame has it: in front
.equ STACK_OFF,0x10000          // stack top (grows down toward 0x05000)
.equ TR,       0x10000          // 64 KiB: handshake transcript
.equ VB,       0x20000          // 64 KiB: client record tag buffer
.equ SB,       0x30000          // 64 KiB: seal scratch
.equ OB,       0x40000          // 256 KiB: outgoing flight / response scratch
.equ OBMAX,    0x40000
.equ TABE,     0x80000          // 128 KiB: edwards25519 base table (64 x 16 entries of 128B)
.equ TABP,     0xa0000          // 128 KiB: P-256 comb table (behind TABE: `comb`)
.equ NPOOL,    64
.equ POOL,     0xc0000          // 8 KiB + 128B: ECDSA nonces, 128B each (`stock`; behind TABP, 16 KiB-aligned)
// Where the card cuts frames (TSO): BIGS buffers of 64 KiB, which the processor fills in a
// circle (BIGN). In a buffer:
.ifndef BIGSH
  .equ BIGSH,  3                // (make BIGSH=n, for tests: 2^n of them, 2 to 16)
.endif
.equ BIGS,     1 << BIGSH
.equ BIGB,     0x100000         // BIGS x 64 KiB: the second megabyte
.equ BIGQ,     0                // word: frames queued for the card when the buffer was given out
.equ BIGP,     128              // the frame's records: behind its headers (54 bytes, over IPv6 74)
.equ BIGPAY,   0xff00           // and the card's 12 in front of those; so many bytes at most
.equ CPUBSS,   0x200000         // 2 MiB per processor
.if BIGSH < 1 || BIGB + (BIGS << 16) > CPUBSS
  .error "a processor's frames for the card to cut: 2 to 16, in the second megabyte of its BSS"
.endif

// --- Protocol & table equates (matching ../k15/src/os.asm) ---
.ifndef KEYLIFE
  .equ KEYLIFE, 24
.endif
.ifndef WIN
  .equ WIN,     10
.endif
.ifndef TSHARE
  .equ TSHARE,  3
.endif
.ifndef IDLE
  .equ IDLE,    64
.endif
.ifndef DHMAX
  .equ DHMAX,   (1 << 20)
.endif
.equ BUCKET,    16
.equ HINT,      0x3fc0
.equ CHMAX,     (1 << 12) - 16

// Early segment (`oohold`)
.equ OO_TAG,    0
.equ OO_SEQ,    4
.equ OO_LEN,    8
.equ OO_FIN,    12
.equ OO_DATA,   16

// Timer queue entry (`tarm`)
.equ T_RTO,     0
.ifdef OURIP6                   // (An image with IPv6: the frame's type's second byte, which is
.equ T_VAIN,    13             // 0 over IPv4 and after `tcp6`: 22 is the client's address there)
.else
.equ T_VAIN,    22             // byte: sent to in vain, so often in a row (timer.s)
.endif
.equ T_TIME,    38
.equ T_ACK,     42
.equ T_TRY,     46

// Handshake buffer (`hsnew`): 1 << HS_SHIFT bytes, the power of two from 4 KiB up that
// holds the chain and 512 bytes more behind HS_FL. The image's: the descriptor's
// D_HS_SHIFT, which k15's tools/mkimage.py chooses so, up to 16; and it takes no chain of more
// than 0x10000 - 5120 bytes (the transcript: the chain, and up to 4,883 bytes of the rest)
// or more than 0x10000 - CHMAX - 0x200 (tls.s). What it counts on, it finds here:
.if (CHMAX - 4080) | (VB - TR - 0x10000) | (OBMAX - 0x40000)
  .error "k15's tools/mkimage.py checks the chain and what port 80 says against CHMAX, TR's 64 KiB and OBMAX as they are"
.endif
.equ HS_OWNER,  0
.equ HS_FLEN,   8
.equ HS_CH,     16
.equ HS_FL,     16

// Key schedule slot offsets (from SLOTS + 128)
.equ S_Z,      -128
.equ S_EH,     -96
.equ S_ES,     -64
.equ S_D,      -32
.equ S_HS,      0
.equ S_TS,      32
.equ S_TH,      64
.equ S_D1,      96

// Connection slot (relative to x24): PSLOT=24 (port 80), TSLOT=128 (TLS)
.equ C_IP,      0
.equ C_PORT,    4
.equ C_FLG,     6
.equ F_CLOSED,  1
.equ F_DEFER,   2
.equ F_DEFER_BIT, 1
.equ F_SYN,     16
.equ F_DUP,     0x20
.equ F_DUP3,    0x60
.equ C_AGE,     7
.equ C_NXT,     8
.equ C_SND,     12
.equ C_ACK,     16
.equ PSLOT,     24
.equ C_ST,      20
.equ C_SR,      24
.equ C_RS,      28
.equ C_AS,      32
.equ C_HS,      34
.equ C_LEN,     36
.equ C_FL2,     38
.equ F_FIN,     2
.equ F_ARMED,   4
.equ F_HRR,     8
.equ F_CA,      8
.equ C_CW,      39
.equ C_KIV,     40
.equ C_T0,      100
.equ C_RTO,     104
.equ TSLOT,     128

// --- Read-only data (behind `codend` in the image: link.ld; moved to a 2 MiB boundary at
// boot). Said before the code, so that `label - robase` is a number where the code is assembled. ---
.section .rodata, "a"
.balign 8
.globl robase
robase:
.ifndef CRYPTO                  // (CRYPTO: `aese` shifts the rows)
SR:     .byte 0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11      // AES ShiftRows, for `tbl` (`aesr`)
.endif
IPH:    .word 0x00450008, 0x06400040    // what every IPv4 frame of ours has (`tcp_seg`; near robase: `ldp`)
CVH:    .quad 0xf8000303fc00000f        // tls.s: what a CertificateVerify begins with, less its lengths
HEAD:   .ascii "\0\0\0HEAD GET "         // request.s: the methods we answer (a pair of qwords with FNV's first),
FNV:    .word 0xb347da67, 0x01000193    // the hash of a path: where it starts, and the prime;
Q0:     .ascii ";q=0"                   // and what says of an encoding that the client does not want it

L_DER:  .byte 32, 7;  .ascii "derived"
L_SHTS: .byte 32, 12; .ascii "s hs traffic"
L_SATS: .byte 32, 12; .ascii "s ap traffic"
L_CATS: .byte 32, 12; .ascii "c ap traffic"
L_FIN:  .byte 32, 8;  .ascii "finished"
L_KEY:  .byte 16, 3;  .ascii "key"
L_IV:   .byte 12, 2;  .ascii "iv"
TLS13:  .ascii "tls13 "

CVCTX:  .asciz "TLS 1.3, server CertificateVerify"
L_HRR:  .ascii "HelloRetryRequest"

// What `seek` looks for in a request (request.s): a byte that says how many, then so many
// bytes, each with its bit 5 set ("*": a line's end, as `seek` sees it).
H_AE:   .byte 17; .ascii "*accept-encoding:"
H_INM:  .byte 15; .ascii "*if-none-match:"
T_BR:   .byte 2;  .ascii "br"
T_GZ:   .byte 4;  .ascii "gzip"
H_HOST: .byte 6;  .ascii "*host:"

.ifndef OURIP
// What every DHCP message of ours has (`dhsend`). DHHDR: the 32 bytes behind the frame's
// type: IPv4, 328 bytes, UDP, to everybody; from port 68 to port 67, 308 bytes; a request,
// of an Ethernet card. DHOPT: the 8 bytes from 278 on: the four that say there are options,
// which message this is (53: DISCOVER), and that this was all (255).
        .fill (robase - .) & 15, 1, 0   // (`ldp q`: a multiple of 16 from x27, wherever that is)
DHHDR:  .byte 0x45, 0, 328 >> 8, 328 & 255, 0, 0, 0, 0, 64, 17, 0, 0, 0, 0, 0, 0
        .byte 255, 255, 255, 255, 0, 68, 0, 67, 308 >> 8, 308 & 255, 0, 0, 1, 1, 6, 0
DHOPT:  .byte 0x63, 0x82, 0x53, 0x63, 53, 1, 1, 255
.endif

.ifdef OURIP6
SYNOP6: .byte 2, 4, 1440 >> 8, 1440 & 255, 1, 3, 3, 0   // (SYNOPT over IPv6, in front of it: `tcp_seg`)
.endif

SYNOPT: .byte 2, 4, 1460 >> 8, 1460 & 255, 1, 3, 3, 0
        .fill (robase - .) & 1, 1, 0    // (as .balign 2, but `. - robase` stays a number: DESC)
MSSTAB: .hword 216, 536, 1220, 1440
SHTAIL: .byte 0x13, 0x01, 0x00, 0x00, 0x2e, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04
        .byte 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20

.if VIRT == 0
// What `nicinit` (genet.s) writes to the card's registers, in U-Boot's order: offset, value
// (halfwords: the offset + 1 and the value if it fits in one, + 3 and its two halves if
// not; the offset alone if it is 0, which a table's first is not).
.macro gw off, val
  .if \val >> 16
        .hword \off + 3, \val & 0xffff, \val >> 16
  .elseif \val
        .hword \off + 1, \val
  .else
        .hword \off
  .endif
.endm
GTAB:   gw 0x0004, 3                    // SYS_PORT_CTRL: PORT_MODE_EXT_GPHY
        gw 0x0008, 2                    // SYS_RBUF_FLUSH_CTRL: flush,
        gw 0x0008, 0                    // and no more
        gw 0x0808, 0                    // UMAC_CMD: the MAC off,
        gw 0x0808, 0xa000               // reset with its clock looped back (SW_RESET | LCL_LOOP_EN),
        gw 0x0808, 0                    // and out of it
        gw 0x0814, 1536                 // UMAC_MAX_FRAME_LEN
        gw 0x0300, 2                    // RBUF_CTRL: RBUF_ALIGN_2B
        gw 0x03b4, 1                    // RBUF_TBUF_SIZE_CTRL
        gw 0x5044, 0                    // TDMA, RDMA DMA_CTRL: both off
        gw 0x3044, 0
        gw 0x0b34, 1                    // UMAC_TX_FLUSH: flush,
        gw 0x0b34, 0                    // and no more
        gw 0x304c, 8                    // RDMA: DMA_SCB_BURST_SIZE
        gw 0x3014, 0                    // DMA_START_ADDR
        gw 0x302c, 0                    // RDMA_READ_PTR
        gw 0x3000, 0                    // RDMA_WRITE_PTR
        gw 0x301c, 767                  // DMA_END_ADDR: 256 descriptors of 3 words
        gw 0x3010, 0x01000800           // DMA_RING_BUF_SIZE: 256 buffers of 2048 bytes
        gw 0x3028, 0x00050010           // RDMA_XON_XOFF_THRESH
        gw 0x3040, 0x10000              // DMA_RING_CFG: ring 16
        gw 0x504c, 8                    // TDMA: DMA_SCB_BURST_SIZE
        gw 0x5014, 0                    // DMA_START_ADDR
        gw 0x5000, 0                    // TDMA_READ_PTR
        gw 0x502c, 0                    // TDMA_WRITE_PTR
        gw 0x501c, 767                  // DMA_END_ADDR
        gw 0x5024, 1                    // DMA_MBUF_DONE_THRESH
        gw 0x5028, 0                    // TDMA_FLOW_PERIOD
        gw 0x5010, 0x01000800           // DMA_RING_BUF_SIZE
        gw 0x5040, 0x10000              // DMA_RING_CFG: ring 16
        .hword 0
        gw 0x5044, 0x20001              // (once the descriptors are filled in) DMA_CTRL:
        gw 0x3044, 0x20001              // ring 16's buffers, DMA_EN
        .hword 0
.endif

// The curves' part (tools/ecgen.py, from k15's tools/ec.py: public): what `ecinit` reads
// (NLOW, EB, REGC) and the programs `vm` runs (X_...). The key is the descriptor's (D_KEY).
.include "ec.inc"

// SYSID: the system's last 16 bytes, for k15's tools/mkimage.py (nothing here reads them): which
// system this is, so that it makes an image only of what it knows, and with what this
// variant needs (an IPv4 address, or none: DHCP; an IPv6 address, or none). VFLAGS: bit 0
// OURIP, 1 OURIP6, 2 HZ, 3 VIRT, 4 CRYPTO, 5 TSO, 6 a system for tests (TESTOPTS), 7 DEBUG.
// VMORE, the upper half of the word that says where robase is (which is below 4096): bit 0
// MON, whose image has room for the numbers at the end of what port 80 says.
.set VFLAGS, (HZ << 2) | (VIRT << 3) | (TESTOPTS << 6)
.ifdef OURIP
  .set VFLAGS, VFLAGS | 1
.endif
.ifdef OURIP6
  .set VFLAGS, VFLAGS | 2
.endif
.ifdef CRYPTO
  .set VFLAGS, VFLAGS | 16
.endif
.ifdef TSO
  .set VFLAGS, VFLAGS | 32
.endif
.ifdef DEBUG
  .set VFLAGS, VFLAGS | 128
.endif
.set VMORE, 0
.ifdef MON
  .set VMORE, 1
.endif
        .fill (robase - .) & 7, 1, 0    // (robase is 8-aligned: link.ld)
SYSID:  .ascii "k15a"
        .byte DVER, VFLAGS, ETAG_AT, ETAG_LEN
        .hword DESC - robase, VMORE     // (where robase is: the system's length less this)
        .word RAMSZ
// DESC: the system ends here (link.ld: `sysend`), and the image's own part begins: the
// descriptor (os.s above: D_...), the key, EncryptedExtensions and Certificate as they are
// sent (EECERT), the site (SITE: D_SITE_OFF). k15's tools/mkimage.py puts them there.
.globl DESC
DESC:
.equ EECERT, DESC + D_EECERT
.if DESC - robase + D_EECERT > 4095 || (DESC - robase) & 7
  .error "the descriptor, its key and EECERT are to be one `add` or `ldrb` from x27, and 8-aligned"
.endif

// site r: r = SITE, the site's start (the descriptor says where it is: it lies behind the
// certificate, which can be long, and can be megabytes itself). Two instructions.
.macro site r
        ldrsw \r, [x27, #DESC - robase + D_SITE_OFF]
        add \r, x27, \r
.endm

// --- The rings (poll.s: `poll` and `rput`; here, for test/drv.s stands before poll.s) ---
// A processor's ring (MYRING; `tables`, `apgo`): two counts, 64 bytes apart, of the frames
// the first processor has put in (at 0: its to write) and of those the ring's processor has
// taken out (at 64: its to write); then n places of 2 KiB (n = HSMASK + 1), the first one
// 2 KiB from the ring's start: a frame's length (P_LEN: 16 bytes in front of it), and the
// frame, as it came.
// A count is written with `stlr` and read with `ldar` by the other side, which makes what
// went before it on the one side come before what follows on the other: a frame is in its
// place, all of it, before the count that says so, and whoever sees that count reads the
// frame after; a place's frame has been read, and answered, before the count that gives
// the place back, and whoever sees that count writes there after.

// ringn none: x25 = the next frame in this processor's ring, where it stays until `ringd`
// (its length in front of it); if there is none, on to \none (with hs, and x25 is junk).
// x19 = where the ring's count of frames taken out is, w20 = that count: `ringd` wants
// them as they are. Clobbers x17 and the flags.
.if HSMASK - MYRING - 8
  .error "ringn and rput read MYRING | HSMASK (and the zeros behind it) as a pair"
.endif
.macro ringn none
        ldp x19, x17, [x28, #MYRING]     // (and HSMASK: n - 1)
        ldar w25, [x19]                  // frames put in (see above),
        ldr w20, [x19, #64]!             // frames taken out
        cmp w25, w20
        b.eq \none
        and w17, w20, w17
        add x25, x19, x17, lsl #11
        add x25, x25, #2048 + 16 - 64
.endm
// ringd: that frame is done with: its place is the first processor's to fill again. x25
// still points there: whoever needs FR next says so (`poll`, where there is no frame).
// eq, and lo, at every 32nd frame.
.macro ringd
        add w20, w20, #1
        stlr w20, [x19]                  // (see above: nothing of ours looks at the frame after this)
        tst w20, #31
.endm

// count n (make MON=1; nothing otherwise): one more of this processor's count n (MONC: 0 naps,
// 1 handshakes, 2 requests answered, 3 frames lost). Clobbers \r.
.macro count n, r=w16
.ifdef MON
        ldr \r, [x28, #MONC + 4 * \n]
        add \r, \r, #1
        str \r, [x28, #MONC + 4 * \n]
.endif
.endm

// --- Subsystems (.text: instructions only) ---
.ifdef DEBUG
.include "debug.s"              // (make DEBUG=1: `dbg`, `dbgx`; nothing of it in other builds)
.endif
.section .text.start, "ax"
.if HZ
.include "hzstart.s"            // (PLAT=hz: EL1, behind an Image header)
.else
.include "start.s"
.endif

.section .text, "ax"
.include "setup.s"
.include "poll.s"
.if HZ
.include "vpci.s"               // (PLAT=hz: virtio on PCIe, and the generator for `rand`)
.elseif VIRT
.include "virtio.s"
.else
.include "genet.s"
.endif
.include "tcp.s"
.include "ip6.s"
.include "send.s"
.include "request.s"
.include "timer.s"
.ifdef MON
.include "mon.s"                // (make MON=1: what port 80 shows of the machine)
.endif
.include "conn.s"
.include "seg.s"
.include "dhcp.s"
.include "tls.s"
.include "sha.s"
.include "curves.s"
.include "aesgcm.s"
.if HZ
.include "efi.s"                // (PLAT=hz: the way in from UEFI firmware; behind the image's first page)
.endif
