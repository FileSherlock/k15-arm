// virtio.s: `nicinit`, `nicrx`, `txbuf`, `txgo`, `txkick` — the card of QEMU's virt machine
// (PLAT=virt): virtio-net over virtio-mmio, version 2 (virtio 1.0, "modern": QEMU with
// -global virtio-mmio.force-legacy=false), polled, one processor. What ../k15/src/poll.asm
// has as `drain`, `txbuf`, `txgo`, `txkick` and setup.asm as its start; genet.s is the same
// for the Pi 4.
//
// Two queues, 0 receive and 1 transmit, each in a megabyte of the 2 MiB that `nicinit` is
// given (VRX, VTX; Q_* in os.s): the used ring first (an entry is one `ldp` away), the
// avail ring, the descriptors, and from the middle on the frames, 2 KiB apart, each behind
// the 12 bytes of the device's header (VERSION_1 and MAC are all we ask for: no offloads,
// so those stay zero where we send). Buffer i, descriptor i and, to transmit, ring place i
// are one: only the order in which receive buffers come back is the device's to say.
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
        mov w5, #1 << 5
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

// nicrx: the next frame the device has for us, if there is one: to FR (x25; copied in 32s,
// so up to 32 bytes more), its length to RXLEN, its buffer back to the device, and ne.
// None: eq, and the device hears of what we have queued for it (`txkick`: `poll` needs that
// then; not in a test build, where `tnic` sees `txbuf` wait for the device). A frame of
// more than 1514 bytes (or with less than the device's header) is dropped: eq as well.
// Clobbers x0-x8, x16, x17, v0, v1.
nicrx:  ldr x16, [x28, #VRX]             // queue 0: its megabyte, the used ring first
        ldrh w3, [x16, #Q_AVAIL + 2]     // buffers given to the device: N, and each that came back
        ldrh w6, [x16, #Q_USED + 2]      // buffers it has used (16 bits of each count)
        ldr w7, [x28, #VRXK]
        sub w6, w6, w7                   // + N
        cmp w3, w6, uxth                 // as many: none has come back since
.if TEST
        b.eq 9f                          // (`tnic`, test/drv.s, tells the device itself, or not)
.else
        b.eq txkick
.endif
        dmb ishld                        // (then what it wrote before saying so is there to read)
        bic w4, w3, w7                   // the oldest one's place in the used ring
        add x5, x16, x4, lsl #3
        ldp w8, w2, [x5, #Q_USED + 4]    // which buffer, and how many bytes in it
        bic w8, w8, w7                   // (the device's word: kept inside our buffers)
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
        mov w17, #0
        b vtell

// txbuf: x19 = where to build the next frame to send (2036 bytes; the 12 in front are the
// device's and stay zero). Each frame has its own buffer, the next of N in a circle; while
// the device still has all N, it is told (`txkick`) and waited for. Keeps every register
// but x16, x17; keeps the flags.
txfull: mov x19, x30
        bl txkick
        mov x30, x19
.if TEST
vtxbuf:
.else
txbuf:
.endif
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
        ret

// txgo: queues the frame of x2 bytes (below 2^32) at x19, where `txbuf` said. It goes out
// with `txkick`. Keeps the flags and every register but x16, x17.
.if TEST
vtxgo:
.else
txgo:
.endif
        and x16, x19, #-0x100000         // the queue's megabyte (VTX), and in it
        bfxil x16, x19, #7, #13          // Q_DESC + 16 i, from Q_BUF + 2048 i: its descriptor
        add x17, x2, #Q_HDR
        str x17, [x16, #8]               // length with the header; flags 0: for the device to read
        and x16, x16, #-0x100000
        ldrh w17, [x16, #Q_AVAIL + 2]    // (the ring has had the place's number since `nicinit`)
        add w17, w17, #1
        dmb ishst
        strh w17, [x16, #Q_AVAIL + 2]
        mov w17, #1
        strb w17, [x28, #TXK]
        ret

// txkick: tells the device that there are frames to send, if there are some it has not
// been told about (TXK = 1) and it wants to be told. That costs more than all else we do
// for a frame, so `nicrx` does it when nothing more has come (for `poll`), not for every one.
// Keeps the flags and every register but x16, x17.
.if TEST
vtxkick:
.else
txkick:
.endif
        ldrb w17, [x28, #TXK]            // 1: which is queue 1's number too
        cbz w17, 9f
        strb wzr, [x28, #TXK]
        ldr x16, [x28, #VTX]
        // falls through

// vtell: the device hears that queue w17 (x16 = its megabyte) has more for it, unless its
// used ring's flags say that it looks by itself. Clobbers x16; keeps the flags.
vtell:  dmb ish                          // (what we wrote is there before we read what it says)
        ldrh w16, [x16, #Q_USED]
        tbnz w16, #0, 9f                 // NO_NOTIFY
        ldr x16, [x28, #VREG]
        str w17, [x16, #0x50]            // QueueNotify
9:      ret
