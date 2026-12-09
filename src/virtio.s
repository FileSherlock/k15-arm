// virtio.s: `nicinit`, `drain`, `txbuf`, `txgo`, `txkick` — the card of QEMU's virt machine
// (PLAT=virt): virtio-net over virtio-mmio, version 2 (virtio 1.0, "modern": QEMU with
// -global virtio-mmio.force-legacy=false), polled. What ../k15/src/poll.asm
// has as `drain`, `txbuf`, `txgo`, `txkick` and setup.asm as its start; genet.s is the same
// for the Pi 4.
//
// Two queues, 0 receive and 1 transmit, each in a megabyte of the 2 MiB that `nicinit` is
// given (VRX, VTX; Q_* in os.s): the used ring first (an entry is one `ldp` away), the
// avail ring, the descriptors, and from the middle on the frames, 2 KiB apart, each behind
// the 12 bytes of the device's header (VERSION_1 and MAC are all we ask for: no offloads,
// so those stay zero where we send). Buffer i, descriptor i and, to transmit, ring place i
// are one: only the order in which receive buffers come back is the device's to say.
// (TSO, os.s: we also ask that the device cuts and sums the frames whose 12 bytes say so, if
// it offers that. Such a frame lies in a buffer of its maker's, `sendrun`, and its place's
// descriptor says where: so `txgo` writes a descriptor's address for every frame.)
// The device is told (which leaves the virtual machine) only where it says it wants to be;
// it and we are two processors where QEMU runs, hence the `dmb`s.

.if Q_USED | (Q_DESC ^ (Q_BUF >> 7))
  .error "the used ring comes first; a frame's descriptor is at its address >> 7 (txgo)"
.endif

// nicinit: finds the card among the 32 virtio-mmio devices, resets it and starts it: MAC =
// its address, both queues' rings and buffers in the 2 MiB at x19 (zeroed, 2 MiB-aligned:
// `txgo` finds a queue's megabyte from a frame's address; identity-mapped), N = 256 buffers each or as many as the device allows, all of queue 0's
// handed to it. No card (of version 2): `reset`.
// Clobbers x1-x6, x8-x15. (nicin1: the same with at most w1 buffers a queue, a power of
// two up to 256: for tests.)
nicinit: mov w1, #256
nicin1: li x2, VIRTIO
1:      ldp w4, w5, [x2, #4]             // Version, DeviceID (the slots are virt's: its
        cmp w4, #2                       // magic is in each)
        ccmp w5, #1, #0, eq              // a network card?
        b.eq 2f
        add x2, x2, #0x200
        tbz x2, #14, 1b
        b reset
2:      str wzr, [x2, #0x70]             // Status 0: reset
        mov w4, #3
        str w4, [x2, #0x70]              // ACKNOWLEDGE | DRIVER
        mov w4, #1
.ifdef TSO
        // That the device sums what we send (CSUM, bit 0) and cuts a frame of up to 64 KiB
        // into segments (HOST_TSO4, bit 11; over IPv6: HOST_TSO6, bit 12), if it offers
        // that (DeviceFeatures; DeviceFeaturesSel is 0 too): TSO says which (os.s).
        ldr w5, [x2, #0x10]
.ifdef OURIP6
        mov w6, #0x1801
        and w6, w6, w5
        sbfx w5, w5, #0, #1              // (nothing without CSUM)
        and w6, w6, w5
        lsr w5, w6, #8
        orr w5, w5, w6, lsr #5           // (bit 11 is bit 3 there, bit 12 is bit 7)
        strb w5, [x28, #TSO]
.else
        mov w6, #0x801
        bics wzr, w6, w5                 // (both, or neither)
        csel w6, w6, wzr, eq
        strb w6, [x28, #TSO]
.endif
        orr w5, w6, #1 << 5
.else
        mov w5, #1 << 5
.endif
        stp w5, w4, [x2, #0x20]          // DriverFeatures word 0 (DriverFeaturesSel is 0 since
        str w4, [x2, #0x20]              // the machine's reset) = MAC (bit 5), Sel = 1, word 1 =
                                         // VERSION_1 (bit 32). (QEMU writes a pair in address
                                         // order; the other way round only MAC would not be
                                         // asked for, and QEMU's configuration has it anyway.)
        mov w5, #11
        str w5, [x2, #0x70]              // FEATURES_OK
        ldr x5, [x2, #0x100]             // its configuration: the MAC comes first
        add x9, x28, #NST
        stp x2, x5, [x9], #VTX + 32 - NST // VREG, MAC (and two bytes that nobody reads)
        mov w15, #1
        movz x6, #2048
        movk x6, #2, lsl #32             // a descriptor's end: 2048 bytes, for the device to write
3:      str w4, [x2, #0x30]              // QueueSel: 1, then 0
        ldr w11, [x2, #0x34]             // QueueNumMax
        cmp w11, w1
        csel w11, w11, w1, lo
        str w11, [x2, #0x38]             // QueueNum: N
        sub w12, w11, #1
        neg w10, w11
        add x3, x19, x4, lsl #20         // the queue's megabyte
        add x5, x3, #Q_BUF
        stp x3, x10, [x9, #-32]!         // VTX, VTXK; then VRX, VRXK
        str x5, [x9, #16]                // VTXB
        str x3, [x2, #0xa0]              // QueueDevice: the used ring (Q_USED = 0)
        add x13, x3, #Q_DESC
        str x13, [x2, #0x80]             // QueueDesc
        add x14, x3, #Q_AVAIL
        str x14, [x2, #0x90]             // QueueDriver: the avail ring,
        strh w15, [x14], #4              // its flags: no interrupts (nobody would take them)
        str w15, [x2, #0x44]             // QueueReady
        sub x5, x5, #Q_HDR
4:      add x8, x5, x12, lsl #11         // buffer i = N - 1 .. 0,
        add x10, x13, x12, lsl #4
        stp x8, x6, [x10]                // its descriptor (`txgo` writes a transmit one's end),
        strh w12, [x14, x12, lsl #1]     // and its place in the avail ring (to transmit: for good)
        subs w12, w12, #1
        b.pl 4b
        subs w4, w4, #1
        b.pl 3b
        sturh w11, [x14, #-2]            // queue 0's avail idx = N: every buffer is the device's
        dmb ish
        mov w4, #15
        str w4, [x2, #0x70]              // DRIVER_OK
        str wzr, [x2, #0x50]             // QueueNotify 0: there are buffers
        ret

// drain: every frame the device has for us goes to a processor's ring (`rput`, poll.s), and
// its buffer back to the device, which is told once they all have. A frame of more than
// 1514 bytes (or with less than the device's header) is dropped. The first processor's
// alone (`poll`, `bdrain`). Clobbers x0-x7, x9, x16, x17, v0-v7 and the flags (no more:
// `bdrain` keeps these).
drain:  ldr x16, [x28, #VRX]             // queue 0: its megabyte, the used ring first
.if TEST
        cbz x16, 9f                      // (a test without a card)
.endif
        ldr w7, [x28, #VRXK]             // -N
        ldrh w3, [x16, #Q_AVAIL + 2]     // buffers given to the device: N, and each that came back
        ldrh w6, [x16, #Q_USED + 2]      // buffers it has used (16 bits of each count; ours
        add w5, w3, w7                   // runs on past them here, and is cut to them where
        cmp w6, w5, uxth                 // it is compared). As many, less N: none has come
        b.eq 9f                          // back since (`vtell`'s ret)
1:      dmb ishld                        // (then what it wrote before saying so is there to read)
        bic w4, w3, w7                   // the oldest one's place in the used ring
        add x5, x16, x4, lsl #3
        ldp w17, w2, [x5, #Q_USED + 4]   // which buffer, and how many bytes in it
        bic w17, w17, w7                 // (the device's word: kept inside our buffers)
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
// device's and stay zero), and the transmit queue is this processor's (TXLOCK) until `txgo`,
// which must follow. Each frame has its own buffer, the next of N in a circle; while the
// device still has all N, it is told and waited for. Whoever waits, for the queue or for
// the device, sees to the frames that come meanwhile (`bdrain`), and then calls again: by
// going back to the `bl` that brought it here, which is how this is to be called.
// Keeps x0-x15 (and x18 up); clobbers x16, x17, v0-v7 and the flags.
// (Where the device cuts frames, TSO: x17 = the descriptor of the frame's place in the ring,
// which `txgo` wants as it is.)
// The lock: taken with `ldaxr`/`stlxr`, given back with `stlr`: what the last one to hold it
// wrote to the queue before that (the count of frames queued) is what we read after.
.if TEST
vtxbuf:
.else
txbuf:
.endif
0:      ldaxr w16, [x26]                 // TXLOCK (x26's first)
        cbnz w16, txwait
        stlxr w16, w26, [x26]            // (not 0)
        cbnz w16, 0b
        ldr x16, [x28, #VTX]             // queue 1
        ldrh w17, [x16, #Q_AVAIL + 2]    // frames queued,
        ldrh w19, [x16, #Q_USED + 2]     // frames sent (16 bits of each count)
        ldr w16, [x28, #VTXK]
        sub w19, w17, w19
        add w19, w19, w16                // those the device has - N:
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
// register but x16, x17.
// (TSO: x17 = what `txbuf` left there; and the frame may be anywhere, behind 12 bytes for
// the device that say what it is to do with it: `tcp_seg`. A place's descriptor is written
// anew for every frame: the one before may have been such a frame.)
.if TEST
vtxgo:
.else
txgo:
.endif
.ifdef TSO
        sub x16, x19, #Q_HDR             // The place's descriptor (x17): the frame, which may be
        str x16, [x17]                   // one of the caller's own, with the 12 bytes in front;
        add x16, x2, #Q_HDR
        str x16, [x17, #8]               // its length with them; flags 0: for the device to read
        and x16, x17, #-0x100000         // (the queue's megabyte: VTX)
.else
        and x16, x19, #-0x100000         // the queue's megabyte (VTX), and in it
        bfxil x16, x19, #7, #13          // Q_DESC + 16 i, from Q_BUF + 2048 i: its descriptor
        add x17, x2, #Q_HDR
        str x17, [x16, #8]               // length with the header; flags 0: for the device to read
        and x16, x16, #-0x100000
.endif
        ldrh w17, [x16, #Q_AVAIL + 2]    // (the ring has had the place's number since `nicinit`)
        add w17, w17, #1
        dmb ishst
        strh w17, [x16, #Q_AVAIL + 2]
        str w26, [x28, #TXK]             // (not 0: x26 is SHARED into its block; a test's lies below 4 GiB)
        stlr wzr, [x26]                  // TXLOCK (see `txbuf`)
        ret

// txkick: tells the device that there are frames to send, if this processor has queued
// some that it has not told it about (TXK is not 0) and the device wants to be told. That
// costs more than all else we do for a frame, so `poll` does it when nothing more has come,
// and every 32 frames, not for every one. (txnow: whether we have or not.)
// Keeps the flags (`poll` counts on that) and every register but x16, x17.
.if TEST
vtxkick:
.else
txkick:
.endif
        ldr w17, [x28, #TXK]
        cbz w17, 9f
txnow:  str wzr, [x28, #TXK]
        ldr x16, [x28, #VTX]
        // falls through

// vtell: the device hears that the queue whose megabyte is x16 has more for it, unless its
// used ring's flags say that it looks by itself. Which queue: the megabyte's number says,
// 0 or 1 (`nicinit`: the block is 2 MiB-aligned). Clobbers x16, x17; keeps the flags.
vtell:  dmb ish                          // (what we wrote is there before we read what it says)
        ldrh w17, [x16, #Q_USED]
        tbnz w17, #0, 9f                 // NO_NOTIFY
        ubfx x17, x16, #20, #1
        ldr x16, [x28, #VREG]
        str w17, [x16, #0x50]            // QueueNotify
9:      ret

        // (`txbuf`, where it must wait)
txfull: stlr wzr, [x26]                  // No room: the queue is free while we wait, and the
        mov x19, x30                     // device hears of what is queued (some other
        bl txnow                         // processor's too, which may not have said yet)
        mov x30, x19
txwait: sub x30, x30, #4                 // (back to the caller's `bl txbuf`, by way of the
        bdrainm                          // frames that have come: `bdrain`, poll.s, is here)
