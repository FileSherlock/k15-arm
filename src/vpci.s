// vpci.s: `nicinit`, `drain`, `txbuf`, `txgo`, `txkick`, and `vdraw` for `rand` — the cards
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
.equ Q_LEFT,   0x0fe8               // dword (the generator's): bytes of its buffer not yet taken
.equ VRNQ,     VTX + 0x20           // qword: the generator's queue's megabyte (`vinit`'s notes
                                    // on it follow the network card's: 24 bytes)
.if Q_NOTE < Q_AVAIL + 6 + 2 * 256 || Q_NOTE + 16 > Q_DESC
  .error "Q_NOTE is between the avail ring and the descriptors"
.endif

// nicinit: finds the network card and the generator (virtio-rng), resets them and starts
// them: MAC = the card's address, its two queues as virtio.s's `nicinit` makes them (N = 256
// buffers each or as many as it allows, all of queue 0's handed to it), the generator's
// one buffer handed to it. Either missing: `reset`. Clobbers x1-x6, x8-x16.
nicinit:
        mov x15, x30
        movz w16, #0x1af4                // the generator: 1af4:1044, queue 0 of one buffer,
        movk w16, #0x1044, lsl #16       // behind the card's block
        mov w1, #1
        mov w4, #0
        add x8, x19, #0x200, lsl #12
        add x9, x28, #VRNQ + 32          // (its notes: VRNQ)
        bl vinit
        sub w16, w16, #0x30, lsl #12     // the network card: 1af4:1041, queues 1 and 0, in
        mov w1, #256                     // the card's block
        mov w4, #1
        mov x8, x19
        bl vinit
        ldr x2, [x10, #0x2000]           // its configuration: the MAC comes first
        str x2, [x28, #MAC]              // (and two bytes that nobody reads)
        ret x15

// vinit: finds the card whose IDs are w16 (device << 16 | vendor), resets it and starts it
// with the features VERSION_1 (bit 32), and MAC (bit 5) if it has two queues (and what TSO
// is, if it offers that: os.s): queues w4 (0 or 1) down to 0 in megabytes x8 + q MiB (zeroed,
// 1 MiB-aligned), each of N = w1 buffers or as many as the card allows (a power of two up
// to 256), all of queue 0's handed to it;
// virtio.s's notes on each in the 32 bytes below x9, which goes down by as much (megabyte,
// -N, megabyte + Q_BUF: VRNQ, then VTX, VRX: queue 0's are the last written). No such card,
// or none that takes these features: `reset`. Gives x10 = its registers. Keeps x1, x8, x16;
// clobbers x2-x6, x11-x14.
// (Bus master on before the reset: a card the kernel before us left running stopped when it
// lost that, and is not started again by getting it back: QEMU's virtio-pci.)
vinit:  movz x2, #(ECAM >> 16) & 0xffff, lsl #16
        movk x2, #ECAM >> 32, lsl #32
        mov w14, #0x604                  // (a bridge's class 6, subclass 4)
        mov w6, #0x406
1:      ldr w12, [x2]                    // vendor | device:
        subs w11, w12, w16               // w11 = 0: the card;
        ldrh w12, [x2, #0x0a]
        ccmp w12, w14, #4, ne            // eq: it, or a bridge
        b.ne 3f
        strh w6, [x2, #4]                // command: memory, bus master (INTx off)
        cbz w11, 2f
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
.ifdef TSO
        // That the card sums what we send (CSUM, bit 0) and cuts a frame of up to 64 KiB
        // into segments (HOST_TSO4, bit 11; over IPv6: HOST_TSO6, bit 12), if it offers
        // that (device_feature, word 0: device_feature_select is what the Linux before us
        // left there, 1, and a reset does not change it): TSO says which (os.s). (The
        // generator offers none of them, and comes first.)
        str wzr, [x10]
        ldr w2, [x10, #0x04]
.ifdef OURIP6
        mov w3, #0x1801
        and w3, w3, w2
        sbfx w2, w2, #0, #1              // (nothing without CSUM)
        and w3, w3, w2
        lsr w2, w3, #8
        orr w2, w2, w3, lsr #5           // (bit 11 is bit 3 there, bit 12 is bit 7)
        strb w2, [x28, #TSO]
.else
        mov w3, #0x801
        bics wzr, w3, w2                 // (both, or neither)
        csel w3, w3, wzr, eq
        strb w3, [x28, #TSO]
.endif
        orr x12, x3, x4, lsl #5
        lsl x12, x12, #32
.else
        lsl x12, x4, #32 + 5
.endif
        str x12, [x10, #0x08]            // select 0: MAC for the network card (w4 = 1)
        mov w12, #11
        strb w12, [x10, #0x14]           // FEATURES_OK,
        ldrb w12, [x10, #0x14]
        tbz w12, #3, reset               // if it takes them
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
        strh wzr, [x2]                   // queue 0: there are buffers (x2: where it is told)
        ret

// drain: every frame the card has for us goes to a processor's ring (`rput`, poll.s), and
// its buffer back to the card, which is told once they all have. A frame of more than 1514
// bytes (or with less than the card's header) is dropped. The first processor's alone
// (`poll`, `bdrain`). Clobbers x0-x7, x9, x16, x17, v0-v7 and the flags (no more: `bdrain`
// keeps these). (virtio.s's.)
drain:  ldr x16, [x28, #VRX]             // queue 0: its megabyte, the used ring first
        ldr w7, [x28, #VRXK]             // -N
        ldrh w3, [x16, #Q_AVAIL + 2]     // buffers given to the card: N, and each that came back
        ldrh w6, [x16, #Q_USED + 2]      // buffers it has used (16 bits of each count; ours
        add w5, w3, w7                   // runs on past them here, and is cut to them where
        cmp w6, w5, uxth                 // it is compared). As many, less N: none has come
        b.eq 9f                          // back since (`vtell`'s ret)
1:      dmb ishld                        // (then what it wrote before saying so is there to read)
        bic w4, w3, w7                   // the oldest one's place in the used ring
        add x5, x16, x4, lsl #3
        ldp w17, w2, [x5, #Q_USED + 4]   // which buffer, and how many bytes in it
        bic w17, w17, w7                 // (the card's word: kept inside our buffers)
        add x1, x16, #Q_BUF
        add x1, x1, x17, lsl #11         // the frame
        sub w2, w2, #Q_HDR
        cmp w2, #1514
        b.hi 2f                          // too long
        rput
2:      add x5, x16, x4, lsl #1          // The buffer goes back: the avail ring's next place
        strh w17, [x5, #Q_AVAIL + 4]     // has the same number (the counts are N apart).
        add w3, w3, #1
        dmb ishst
        strh w3, [x16, #Q_AVAIL + 2]
        ldrh w6, [x16, #Q_USED + 2]      // Another?
        add w5, w3, w7
        cmp w6, w5, uxth
        b.ne 1b
        b vtell                          // (its ret is ours)

// txbuf: x19 = where to build the next frame to send (2036 bytes; the 12 in front are the
// card's and stay zero), and the transmit queue is this processor's (TXLOCK) until `txgo`,
// which must follow. Each frame has its own buffer, the next of N in a circle; while the
// card still has all N, it is told and waited for. Whoever waits, for the queue or for the
// card, sees to the frames that come meanwhile (`bdrain`), and then calls again: by going
// back to the `bl` that brought it here, which is how this is to be called. Keeps x0-x15
// (and x18 up); clobbers x16, x17, v0-v7 and the flags. (virtio.s's, the lock too: see there;
// and x17 for `txgo`, where the card cuts frames: TSO.)
txbuf:  ldaxr w16, [x26]                 // TXLOCK (x26's first)
        cbnz w16, txwait
        stlxr w16, w26, [x26]            // (not 0)
        cbnz w16, txbuf
        ldr x16, [x28, #VTX]             // queue 1
        ldrh w17, [x16, #Q_AVAIL + 2]    // frames queued,
        ldrh w19, [x16, #Q_USED + 2]     // frames sent (16 bits of each count)
        ldr w16, [x28, #VTXK]
        sub w19, w17, w19
        add w19, w19, w16                // those the card has - N:
        tbz w19, #15, txfull             // below zero unless it has them all
        bic w17, w17, w16                // buffer = descriptor = ring place
        ldr x19, [x28, #VTXB]
        add x19, x19, x17, lsl #11
.ifdef TSO
        and x17, x19, #-0x100000         // (x17 = the place's descriptor, for `txgo`: in the
        bfxil x17, x19, #7, #13          // queue's megabyte, Q_DESC + 16 i for Q_BUF + 2048 i)
.endif
        ret
        // (txfull, where it must wait: at the file's end)

// txgo: queues the frame of x2 bytes (below 2^32) at x19, where `txbuf` said, and the queue
// is free for the next (TXLOCK). It goes out with `txkick`. Keeps the flags and every
// register but x16, x17. (virtio.s's: with TSO, x17 = what `txbuf` left there, and the frame
// may be anywhere, behind its 12 bytes for the card.)
txgo:
.ifdef TSO
        sub x16, x19, #Q_HDR             // The place's descriptor (x17): the frame, which may be
        str x16, [x17]                   // one of the caller's own, with the 12 bytes in front;
        add x16, x2, #Q_HDR
        str x16, [x17, #8]               // its length with them; flags 0: for the card to read
        and x16, x17, #-0x100000         // (the queue's megabyte: VTX)
.else
        and x16, x19, #-0x100000         // the queue's megabyte (VTX), and in it
        bfxil x16, x19, #7, #13          // Q_DESC + 16 i, from Q_BUF + 2048 i: its descriptor
        add x17, x2, #Q_HDR
        str x17, [x16, #8]               // length with the header; flags 0: for the card to read
        and x16, x16, #-0x100000
.endif
        ldrh w17, [x16, #Q_AVAIL + 2]    // (the ring has had the place's number since `nicinit`)
        add w17, w17, #1
        dmb ishst
        strh w17, [x16, #Q_AVAIL + 2]
        str w26, [x28, #TXK]             // (not 0, as for TXLOCK)
        stlr wzr, [x26]                  // TXLOCK
        ret

// txkick: tells the card that there are frames to send, if this processor has queued some
// that it has not told it about (TXK is not 0) and the card wants to be told (txnow: whether we
// have or not). Keeps the flags (`poll` counts on that) and every register but x16, x17.
// (virtio.s's.)
txkick: ldr w17, [x28, #TXK]
        cbz w17, 9f
txnow:  str wzr, [x28, #TXK]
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
// x5, x6 and the flags (`rand` keeps x7). The generator is one for all the processors, and
// so is all of this, the count too (Q_LEFT): `rand` has the lock around it (RNGL), or two
// of them would take the same bytes.
.macro vdraw
        ldr x5, [x28, #VRNQ]             // the generator's queue's megabyte
        ldr w6, [x5, #Q_LEFT]            // bytes of its buffer not yet taken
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
        str w6, [x5, #Q_LEFT]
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

        // (`txbuf`, where it must wait)
txfull: stlr wzr, [x26]                  // No room: the queue is free while we wait, and the
        mov x19, x30                     // card hears of what is queued (some other processor's
        bl txnow                         // too, which may not have said yet)
        mov x30, x19
txwait: sub x30, x30, #4                 // (back to the caller's `bl txbuf`, by way of the
        bdrainm                          // frames that have come: `bdrain`, poll.s, is here)
