// vpci.s: `nicinit`, `nicrx`, `txbuf`, `txgo`, `txkick`, and `vdraw` for `rand` — the cards
// of a Hetzner server (PLAT=hz; os.s takes this file instead of virtio.s): virtio-net and
// virtio-rng on PCIe (virtio 1.0, "modern"), polled. The queues are virtio.s's.
//
// A card is found in the PCIe configuration space (ECAM: the first 16 buses, every
// function) by its IDs. Its registers are in BAR4: where the firmware put it (in the 64-bit
// window at 0x80_0000_0000), or where we put it if nobody has (QEMU's -kernel). They are
// laid out as QEMU lays them out, which is relied on instead of reading the card's
// capabilities: the common configuration at 0, the device's at 0x2000, and queue q is told
// at 0x3000 + 4 q (notify_off_multiplier 4, queue_notify_off q). The PCIe bridges on the
// way, which the kernel before us may have barred from passing on what the cards write to
// memory (kexec), are let pass it again.
// Device memory (the configuration space, BAR4; debug.s's PL011) is read and written only by
// `ldr`/`str` (b, h, w, x) of one general-purpose register at an offset, without writeback:
// a trapped access of any other kind (`ldp`/`stp`, pre- or post-index, SIMD/FP registers,
// exclusives) comes with no instruction syndrome (ESR_EL2.ISV = 0), which KVM cannot hand to
// QEMU: the machine gets an external abort, or is stopped. QEMU's TCG takes them all, so only
// the real server would show it. (RAM, the queues and the buffers, may take anything.) A
// 64-bit access is two 32-bit ones, the lower first (QEMU's way: the common configuration's
// registers are 32 bits wide at most).
//
// The network card: virtio.s's two queues in the 2 MiB at x19, its notes in NST as there.
// The generator: one queue of one buffer of 2 KiB, in the page tables' block (x19 + 2 MiB:
// zeroed, and the tables are at its end). Each queue's megabyte holds, beyond virtio.s's:
.equ Q_NOTE,   0x0ff0               // qword: where the card is told about it; qword: its number
.equ VRNN,     NST + 0x60           // dword: bytes of the generator's buffer not yet taken
.if Q_NOTE < Q_AVAIL + 6 + 2 * 256 || Q_NOTE + 16 > Q_DESC
  .error "Q_NOTE is between the avail ring and the descriptors"
.endif

// nicinit: finds the network card and the generator (virtio-rng), resets them and starts
// them: MAC = the card's address, its two queues as virtio.s's `nicinit` makes them (N = 256
// buffers each or as many as it allows, all of queue 0's handed to it), the generator's
// one buffer handed to it. Either missing: `reset`. Clobbers x1-x6, x8-x15.
nicinit:
        mov x15, x30
        movz w13, #0x1af4                // the generator: 1af4:1044, queue 0 of one buffer,
        movk w13, #0x1044, lsl #16       // behind the card's block
        mov w1, #1
        mov w4, #0
        add x8, x19, #0x200, lsl #12
        bl vinit
        movz w13, #0x1af4                // the network card: 1af4:1041, queues 1 and 0, in
        movk w13, #0x1041, lsl #16       // the card's block
        mov w1, #256
        mov w4, #1
        mov x8, x19
        bl vinit
        ldr x2, [x10, #0x2000]           // its configuration: the MAC comes first
        str x2, [x28, #MAC]              // (and two bytes that nobody reads)
        ret x15

// vinit: finds the card whose IDs are w13 (device << 16 | vendor), resets it and starts it
// with the features VERSION_1 (bit 32), and MAC (bit 5) if it has two queues: queues w4 (0 or
// 1) down to 0 in megabytes x8 + q MiB (zeroed, 1 MiB-aligned), each of N = w1 buffers or as
// many as the card allows (a power of two up to 256), all of queue 0's handed to it;
// virtio.s's notes on each in NST (VRX, VTX: queue 0's are the last written). No such card,
// or none that takes these features: `reset`. Gives x10 = its registers. Clobbers x2-x6, x9,
// x11-x14.
// (Bus master on before the reset: a card the kernel before us left running stopped when it
// lost that, and is not started again by getting it back: QEMU's virtio-pci.)
vinit:  movz x2, #(ECAM >> 16) & 0xffff, lsl #16
        movk x2, #ECAM >> 32, lsl #32
        mov w14, #0x604                  // (a bridge's class 6, subclass 4)
1:      ldr w12, [x2]                    // vendor | device:
        cmp w12, w13
        cset w11, eq                     // w11 = 1: the card;
        ldrh w12, [x2, #0x0a]
        ccmp w12, w14, #4, ne            // eq: it, or a bridge
        b.ne 3f
        mov w12, #0x406
        strh w12, [x2, #4]               // command: memory, bus master (INTx off)
        cbnz w11, 2f
3:      add x2, x2, #1, lsl #12          // the next function
        tbz x2, #24, 1b
        b reset
2:      ldr x10, [x2, #0x20]             // BAR4, and 5: its upper half
        and x10, x10, #-16
        cbnz x10, 4f
        lsl x10, x2, #1                  // none: 0x80_2000_0000 + twice its place in ECAM
        str x10, [x2, #0x20]
4:      strb wzr, [x10, #0x14]           // device_status 0: reset, done when it reads 0
5:      ldrb w12, [x10, #0x14]
        cbnz w12, 5b
        mov w12, #3
        strb w12, [x10, #0x14]           // ACKNOWLEDGE | DRIVER
        mov x12, #0x100000001
        str x12, [x10, #0x08]            // driver_feature_select 1, driver_feature VERSION_1
        lsl x12, x4, #32 + 5
        str x12, [x10, #0x08]            // select 0: MAC for the network card (w4 = 1)
        mov w12, #11
        strb w12, [x10, #0x14]           // FEATURES_OK,
        ldrb w12, [x10, #0x14]
        tbz w12, #3, reset               // if it takes them
        add x9, x28, #VTX + 32
        movz x6, #2048
        movk x6, #2, lsl #32             // a descriptor's end: 2048 bytes, for the device to write
6:      strh w4, [x10, #0x16]            // queue_select: w4, down to 0
        ldrh w11, [x10, #0x18]           // queue_size: the most it takes
        cmp w11, w1
        csel w11, w11, w1, lo
        strh w11, [x10, #0x18]           // N
        neg w2, w11
        add x3, x8, x4, lsl #20          // the queue's megabyte
        add x5, x3, #Q_BUF
        stp x3, x2, [x9, #-32]!          // VTX, VTXK; then VRX, VRXK
        str x5, [x9, #16]                // VTXB
        str x3, [x10, #0x30]             // queue_device: the used ring (Q_USED = 0)
        add x13, x3, #Q_DESC
        str x13, [x10, #0x20]            // queue_desc
        add x14, x3, #Q_AVAIL
        str x14, [x10, #0x28]            // queue_driver: the avail ring,
        mov w2, #1
        strh w2, [x14], #4               // its flags: no interrupts (nobody would take them)
        strh w2, [x10, #0x1c]            // queue_enable
        add x2, x10, #0x3000
        add x2, x2, x4, lsl #2
        stp x2, x4, [x13, #Q_NOTE - Q_DESC] // where it is told about the queue
        sub x5, x5, #Q_HDR
        mov w12, #0
7:      stp x5, x6, [x13], #16           // buffer i = 0 .. N - 1: its descriptor (`txgo`
        strh w12, [x14, x12, lsl #1]     // writes a transmit one's end), its place in the avail
        add x5, x5, #2048                // ring (to transmit: for good)
        add w12, w12, #1
        cmp w12, w11
        b.lo 7b
        subs w4, w4, #1
        b.pl 6b
        sturh w11, [x14, #-2]            // queue 0's avail idx = N: every buffer is the device's
        dmb ish
        mov w12, #15
        strb w12, [x10, #0x14]           // DRIVER_OK
        ldr x12, [x3, #Q_NOTE]
        strh wzr, [x12]                  // queue 0: there are buffers
        ret

// nicrx: the next frame the card has for us, if there is one: to FR (x25; copied in 32s,
// so up to 32 bytes more), its length to RXLEN, its buffer back to the card, and ne.
// None: eq, and `txkick` has told the card of what was queued. A frame of more than 1514
// bytes (or with less than the card's header) is dropped: eq as well. Clobbers x0-x8, x16, x17, v0, v1. (virtio.s's.)
nicrx:  ldr x16, [x28, #VRX]             // queue 0: its megabyte, the used ring first
        ldrh w3, [x16, #Q_AVAIL + 2]     // buffers given to the card: N, and each that came back
        ldrh w6, [x16, #Q_USED + 2]      // buffers it has used (16 bits of each count)
        ldr w7, [x28, #VRXK]
        sub w6, w6, w7                   // + N
        cmp w3, w6, uxth
        b.eq txkick                      // as many: none has come back since (and the card
                                         // hears of what we queued: `poll` counts on it)
        dmb ishld                        // (then what it wrote before saying so is there to read)
        bic w4, w3, w7                   // the oldest one's place in the used ring
        add x5, x16, x4, lsl #3
        ldp w8, w2, [x5, #Q_USED + 4]    // which buffer, and how many bytes in it
        bic w8, w8, w7                   // (the card's word: kept inside our buffers)
        add x1, x16, #Q_BUF
        add x1, x1, x8, lsl #11          // the frame
        sub w2, w2, #Q_HDR
        cmp w2, #1514
        ccmp w2, w2, #0, hi              // eq: too long
        b.eq 2f
        str w2, [x28, #RXLEN]
        mov x0, x25
1:      ldp q0, q1, [x1], #32
        stp q0, q1, [x0], #32
        subs w2, w2, #32
        b.pl 1b                          // (ends below zero: ne, and nothing changes that)
2:      add x5, x16, x4, lsl #1          // The buffer goes back: the avail ring's next place
        strh w8, [x5, #Q_AVAIL + 4]      // has the same number (the counts are N apart).
        add w3, w3, #1
        dmb ishst
        strh w3, [x16, #Q_AVAIL + 2]
        b vtell

// txbuf: x19 = where to build the next frame to send (2036 bytes; the 12 in front are the
// card's and stay zero). Each frame has its own buffer, the next of N in a circle; while
// the card still has all N, it is told (`txkick`) and waited for. Keeps every register
// but x16, x17; keeps the flags. (virtio.s's.)
txfull: mov x19, x30
        bl txkick
        mov x30, x19
txbuf:  ldr x16, [x28, #VTX]             // queue 1
        ldrh w17, [x16, #Q_AVAIL + 2]    // frames queued,
        ldrh w19, [x16, #Q_USED + 2]     // frames sent (16 bits of each count)
        ldr w16, [x28, #VTXK]
        sub w19, w17, w19
        add w19, w19, w16                // those the card has - N:
        tbz w19, #15, txfull             // below zero unless it has them all
        bic w17, w17, w16                // buffer = descriptor = ring place
        ldr x19, [x28, #VTXB]
        add x19, x19, x17, lsl #11
        ret

// txgo: queues the frame of x2 bytes (below 2^32) at x19, where `txbuf` said. It goes out
// with `txkick`. Keeps the flags and every register but x16, x17. (virtio.s's.)
txgo:   and x16, x19, #-0x100000         // the queue's megabyte (VTX), and in it
        bfxil x16, x19, #7, #13          // Q_DESC + 16 i, from Q_BUF + 2048 i: its descriptor
        add x17, x2, #Q_HDR
        str x17, [x16, #8]               // length with the header; flags 0: for the card to read
        and x16, x16, #-0x100000
        ldrh w17, [x16, #Q_AVAIL + 2]    // (the ring has had the place's number since `nicinit`)
        add w17, w17, #1
        dmb ishst
        strh w17, [x16, #Q_AVAIL + 2]
        mov w17, #1
        strb w17, [x28, #TXK]
        ret

// txkick: tells the card that there are frames to send, if there are some it has not been
// told about (TXK = 1) and it wants to be told. Keeps the flags and every register but
// x16, x17. (virtio.s's.)
txkick: ldrb w17, [x28, #TXK]
        cbz w17, 9f
        strb wzr, [x28, #TXK]
        ldr x16, [x28, #VTX]
        // falls through

// vtell: the card hears that the queue whose megabyte is x16 has more for it, unless its
// used ring's flags say that it looks by itself. Clobbers x16, x17; keeps the flags.
vtell:  dmb ish                          // (what we wrote is there before we read what it says)
        ldrh w17, [x16, #Q_USED]
        tbnz w17, #0, 9f                 // NO_NOTIFY
        ldr x17, [x16, #Q_NOTE + 8]      // the queue's number,
        ldr x16, [x16, #Q_NOTE]          // and where it is told
        strh w17, [x16]
9:      ret

// vdraw (for `rand`, curves.s): x4 = 8 bytes from the generator, the next of its buffer from
// the top down. When there are none, the buffer is the generator's, and is waited for; when
// it has given its last, it goes back to the generator, to be filled again while we use
// them. A buffer that comes back with less than 8 bytes is the machine's end. Clobbers
// x5, x6 and the flags (`rand` keeps x7).
.macro vdraw
        add x5, x28, #0x400, lsl #12     // the generator's queue's megabyte (x19 + 2 MiB at boot)
        ldr w6, [x28, #VRNN]             // bytes of its buffer not yet taken
        cbnz w6, 2f
1:      ldrh w6, [x5, #Q_USED + 2]       // none: until its used idx is our avail idx
        ldrh w4, [x5, #Q_AVAIL + 2]
        cmp w6, w4
        b.ne 1b
        dmb ishld
        ldr w6, [x5, #Q_USED + 8]        // the bytes it wrote (at the buffer's start)
        and w6, w6, #0xff8
        cbz w6, reset
2:      sub w6, w6, #8
        str w6, [x28, #VRNN]
        add x4, x5, #Q_BUF
        add x4, x4, x6
        ldur x4, [x4, #-Q_HDR]
        cbnz w6, 3f
        ldrh w6, [x5, #Q_AVAIL + 2]      // the last: the buffer goes back
        add w6, w6, #1
        dmb ish
        strh w6, [x5, #Q_AVAIL + 2]
        ldr x6, [x5, #Q_NOTE]
        dmb ish
        strh wzr, [x6]                   // (queue 0)
3:
.endm
