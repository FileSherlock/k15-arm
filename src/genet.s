// genet.s: `nicinit`, `drain`, `txbuf`, `txgo`, `txkick` — the Raspberry Pi 4's Ethernet: the
// BCM2711's GENET v5 with a BCM54213PE on its MDIO bus (address 1), polled: no interrupts.
// After U-Boot's drivers/net/bcmgenet.c (the order of things, ring 16, the indices) and
// Linux's bcmgenet.h and broadcom.c (the names). Run on a Pi 4 Model B (docs/status.md); its
// registers take a word at a time, the descriptors' too (`nicinit`). QEMU has no GENET.
// (What runs without one, `make test` does, all of it, in an image made for that, where
// the card's registers are RAM and a second processor is the PHY and the firmware:
// plat.inc, test_genet in test/unit.py.)
//
// The 2 MiB block boot gives us (not cached: the card reads and writes it behind our back):
// 256 receive buffers of 2 KiB, then 256 transmit buffers of 2 KiB. Descriptor i of a ring
// is buffer i for good. A receive descriptor says where its buffer is, and `drain` reads
// that there, as U-Boot does; nobody is known to read a transmit descriptor back, so
// `txgo` does not either: the block is behind the processors' BSS, as start.s lays memory
// out, and it finds a buffer from x26. What says how far we are is the card's own
// registers: no state here. A frame to send is built in the processor's own memory (TXF,
// `txbuf`), with no lock held, and `txgo` copies it into the block: nothing else of ours
// writes there.

.equ GENET_HI,          GENET >> 16     // (GENET = 0xfd580000)
.equ SYS_PORT_CTRL,     0x0004          // PORT_MODE_EXT_GPHY = 3
.equ SYS_RBUF_FLUSH_CTRL, 0x0008
.equ EXT_RGMII_OOB_CTRL, 0x008c         // RGMII_LINK 1 << 4, OOB_DISABLE 1 << 5,
                                        // RGMII_MODE_EN 1 << 6, ID_MODE_DIS 1 << 16
.equ RBUF_CTRL,         0x0300          // RBUF_ALIGN_2B = 2
.equ RBUF_TBUF_SIZE_CTRL, 0x03b4
.equ UMAC_CMD,          0x0808          // TX_EN 1, RX_EN 2, speed << 2 (0: 10, 1: 100, 2: 1000), PROMISC 1 << 4,
                                        // SW_RESET 1 << 13, LCL_LOOP_EN 1 << 15
.equ UMAC_MAC0,         0x080c
.equ UMAC_MAC1,         0x0810
.equ UMAC_MAX_FRAME_LEN, 0x0814
.equ UMAC_TX_FLUSH,     0x0b34
.equ MDIO_CMD,          0x0e14          // START_BUSY 1 << 29, RD 2 << 26, WR 1 << 26,
                                        // PHY << 21, register << 16, data
.equ RDMA,              0x2000          // receive: 256 descriptors of 12 bytes (length and
.equ TDMA,              0x4000          // status, address low, high), then the rings' registers,
.equ RING16,            0x1000          // 0x40 each: those of ring 16 (the default one) are here
.equ DMA_PROD_INDEX_R,  RING16 + 0x08   // RDMA_PROD_INDEX: frames the card has put in
.equ DMA_CONS_INDEX_R,  RING16 + 0x0c   // RDMA_CONS_INDEX: frames we have taken out
.equ DMA_CONS_INDEX_T,  RING16 + 0x08   // TDMA_CONS_INDEX: frames the card has sent
.equ DMA_PROD_INDEX_T,  RING16 + 0x0c   // TDMA_PROD_INDEX: frames we have put in
.equ DMA_RING_BUF_SIZE, RING16 + 0x10
.equ DMA_START_ADDR,    RING16 + 0x14
.equ DMA_END_ADDR,      RING16 + 0x1c
.equ DMA_MBUF_DONE_THRESH, RING16 + 0x24
.equ DMA_XON_XOFF_FLOW, RING16 + 0x28   // RDMA_XON_XOFF_THRESH, TDMA_FLOW_PERIOD
.equ DMA_READ_PTR_R,    RING16 + 0x2c   // RDMA_READ_PTR, TDMA_WRITE_PTR
.equ DMA_WRITE_PTR_R,   RING16 + 0x00   // RDMA_WRITE_PTR, TDMA_READ_PTR
.equ DMA_RING_CFG,      RING16 + 0x40   // (behind the 17 rings: what all of them share)
.equ DMA_CTRL,          RING16 + 0x44   // DMA_EN 1, ring 16's buffers 1 << 17
.equ DMA_SCB_BURST_SIZE, RING16 + 0x4c
.equ MBOX_HI,           MBOX >> 16      // (MBOX = 0xfe00b880: read 0x00, status 0x18, write 0x20)

// nicinit: the card made ready, x19 = the block (start.s's, zeroed). Our address goes
// to MAC. Waits for the cable: a server without one has nothing to do. Clobbers x0-x15,
// x19 (512 KiB on, then), the flags.
nicinit:
        mov x15, x30
        movz x1, #0x0003                 // Our address is the firmware's to say: a message
        movk x1, #0x0001, lsl #16        // of 32 bytes on its property channel (8): tag
        movk x1, #8, lsl #32             // 0x00010003, "get board MAC address", with room
        mov w2, #32                      // for 8 bytes of answer (the rest is zeros)
        stp x2, x1, [x19]
        movz x8, #MBOX_HI, lsl #16
        movk x8, #MBOX & 0xffff
1:      ldr w1, [x8, #0x18]
        tbnz w1, #31, 1b                 // (the mailbox is full)
        orr w1, w19, #0xc0000000         // where the firmware sees that memory,
        orr w1, w1, #8                   // and the channel
        dsb st                           // (the message in memory first: wmb, as Linux's
        str w1, [x8, #0x20]              // raspberrypi.c has it: the VideoCore is no part of
                                         // our shareability domain)
2:      ldr w2, [x8, #0x18]
        tbnz w2, #30, 2b                 // (it is empty: no answer yet)
        ldr w2, [x8]
        cmp w2, w1
        b.ne 2b                          // (not the answer to this)
        dsb ld                           // (the answer, then what it says: rmb)
        ldur x10, [x19, #20]
        str x10, [x28, #MAC]             // (six bytes, and two that nobody reads)

        movz x8, #GENET_HI, lsl #16
        add x9, x27, #GTAB - robase
        bl gtab                          // the MAC reset, both rings laid out, both stopped
        add x4, x8, #RDMA
        add x5, x8, #TDMA
        str wzr, [x4, #DMA_PROD_INDEX_R] // The card's counts: to 0 with its pointers, if it
        ldr w1, [x4, #DMA_PROD_INDEX_R]  // lets us (Linux's way: the rings are off, DMA_CTRL
        str w1, [x4, #DMA_CONS_INDEX_R]  // is 0); if it does not (U-Boot: "cannot init"), its
        str wzr, [x5, #DMA_CONS_INDEX_T] // pointers have not moved either, and ours start
        ldr w1, [x5, #DMA_CONS_INDEX_T]  // where they are. What is read back says which.
        str w1, [x5, #DMA_PROD_INDEX_T]
        rev w1, w10
        str w1, [x8, #UMAC_MAC0]
        lsr x1, x10, #32
        rev16 w1, w1
        str w1, [x8, #UMAC_MAC1]
        mov w1, #0x8000                  // every descriptor gets its buffer; a receive one
        movk w1, #0x0800, lsl #16        // says: the card's (DMA_OWN), 2048 bytes of room
3:      add w3, w19, #0x80, lsl #12      // (a transmit buffer: 512 KiB on)
        str w1, [x4], #4                 // (a word at a time: the card's registers take no
        str w19, [x4], #4                // pair. On a Pi 4 an `stp` to an 8-aligned descriptor,
        str wzr, [x4], #4                // every second, wrote its first word and not the
        str wzr, [x5], #4                // address: the card sent from, and received into,
        str w3, [x5], #4                 // the firmware's buffers there)
        str wzr, [x5], #4
        add x19, x19, #2048
        tst x19, #0x7ffff                // (until x19 is where the transmit buffers begin)
        b.ne 3b
        bl gtab                          // both rings go

        // The PHY, as Linux has it for this board ("rgmii-rxid": bcm54xx_config_clock_delay):
        // it delays the receive clock (shadow 7 of register 0x18: read by writing 0x7007;
        // SKEW_EN = bit 8, written with WREN = bit 15), and not the transmit clock (shadow 3
        // of register 0x1c, GTXCLK_EN = bit 9: written with bit 15), which the MAC delays.
        // It is not reset: what it has from power-on (negotiate, every speed) is what we want.
        movz w1, #0x0438, lsl #16
        movk w1, #0x7007
        bl mdio
        movz w1, #0x0838, lsl #16
        bl mdio
        mov w1, #0x8107
        orr w1, w1, w0
        movk w1, #0x0438, lsl #16
        bl mdio
        movz w1, #0x043c, lsl #16
        movk w1, #0x0c00
        bl mdio
        movz w1, #0x083c, lsl #16
        bl mdio
        movz w1, #0x043c, lsl #16
        movk w1, #0x8c00
        bfxil w1, w0, #0, #9
        bl mdio
        // Energy Efficient Ethernet is not offered: the PHY offers it from power-on and does
        // it by itself, and a frame that came while the link went to rest was lost, one in
        // 250 of those that follow an answer of ours at once (seen on a Pi 4: 200 ms each,
        // until the client sent it again; Linux, which has it on, lost them as well). Register
        // 0x3c of device 7, by way of registers 13 and 14, is 0, and the link is negotiated
        // anew (BMCR: ANENABLE | ANRESTART), which the wait below sees through.
        movz w1, #0x042d, lsl #16
        movk w1, #0x0007
        bl mdio
        movz w1, #0x042e, lsl #16
        movk w1, #0x003c
        bl mdio
        movz w1, #0x042d, lsl #16
        movk w1, #0x4007
        bl mdio
        movz w1, #0x042e, lsl #16
        bl mdio
        movz w1, #0x0420, lsl #16
        movk w1, #0x1200
        bl mdio
5:      movz w1, #0x0821, lsl #16        // BMSR: until the link is up and negotiated
        bl mdio
        tbz w0, #2, 5b                   // (LSTATUS)
        tbz w0, #5, 5b                   // (ANEGCOMPLETE)
        ldr w1, [x8, #EXT_RGMII_OOB_CTRL] // The MAC's side of the wires to the PHY: RGMII
        orr w1, w1, #0x70                // (RGMII_MODE_EN), the link is there (RGMII_LINK),
        eor w1, w1, #0x20                // no word of it in the frames (OOB_DISABLE off),
        and w1, w1, #~(1 << 16)          // the transmit clock delayed (ID_MODE_DIS off)
        str w1, [x8, #EXT_RGMII_OOB_CTRL]
        movz w1, #0x0839, lsl #16        // Auxiliary status: what was agreed, bits 8-10:
        bl mdio                          // 6, 7: 1000; 3, 5: 100; 1, 2: 10 Mbit/s (full
        ubfx w0, w0, #8, #3              // duplex is taken for granted: a switch's): the
        mov w1, #3                       // speed is that / 3
        udiv w1, w0, w1
        lsl w1, w1, #2
        orr w1, w1, #0x10                // (CMD_PROMISC: every frame comes up, and `tcp` looks
        str w1, [x8, #UMAC_CMD]          // at whom it is for. Every other driver either sets
        orr w1, w1, #3                   // this or the card's address filters: nothing says
        str w1, [x8, #UMAC_CMD]          // that it hears broadcasts, ARP's, without.) The MAC
        ret x15                          // at that speed, and on: TX_EN | RX_EN

// mdio: the PHY's register as w1 says (2 << 26 to read or 1 << 26 to write, PHY 1 << 21,
// register << 16, data); w0 = what was read in bits 0-15 (above them the command's: every
// caller looks at bits 0-15 only). x8 = GENET. Clobbers w1.
mdio:   str w1, [x8, #MDIO_CMD]
        orr w1, w1, #1 << 29
        str w1, [x8, #MDIO_CMD]          // START_BUSY
1:      ldr w0, [x8, #MDIO_CMD]
        tbnz w0, #29, 1b
        ret

// gtab: the registers the table at x9 names get its values, each with some time behind it
// (U-Boot waits 10 us after some): an offset (a halfword; 0 ends), + 1 if a halfword of
// value follows, + 3 if two (low, high); else the value is 0, which is what the time behind
// the one before leaves in w3. x8 = GENET; x9 moves on past the end. Clobbers w1-w3.
gtab:   ldrh w1, [x9], #2
        cbz w1, 2f
        tbz w1, #0, 1f
        ldrh w3, [x9], #2
        tbz w1, #1, 4f
        ldrh w2, [x9], #2
        orr w3, w3, w2, lsl #16
4:      and w1, w1, #~3
1:      str w3, [x8, x1]
        mov w3, #0x8000
3:      subs w3, w3, #1
        b.ne 3b
        b gtab
2:      ret

// drain: every frame the card has for us goes to a processor's ring (`rput`, poll.s), and
// its buffer is the card's again. One that was damaged or is too long is dropped. The
// first processor's alone (`poll`, `bdrain`).
// Clobbers x0-x7, x9, x16, v0-v7 and the flags (no more: `bdrain` keeps these).
drain:  movz x16, #GENET_HI, lsl #16
        movk x16, #RDMA
        ldr w7, [x16, #DMA_CONS_INDEX_R] // frames we have taken (ours to count)
1:      ldr w9, [x16, #DMA_PROD_INDEX_R] // frames the card has put in
        eor w9, w9, w7
        tst w9, #0xffff
        b.eq 9f
        dmb oshld                        // (what the card says comes before what it wrote: readl)
        add x3, x16, w7, uxtb #2         // its descriptor: which, the count's low 8 bits
        add x3, x3, w7, uxtb #3          // say; 12 bytes each
        ldr w4, [x3]                     // (a word at a time, as `nicinit` writes them)
        ldr w1, [x3, #4]
        ubfx w2, w4, #16, #12            // the length, with two bytes of padding in front
        sub w2, w2, #2                   // (RBUF_ALIGN_2B)
        mov w3, #1518
        tst w4, #0x1f                    // overrun, CRC, RXER, not an octet, too long
        ccmp w2, w3, #2, eq
        b.hi 2f                          // not one to take
        sub w3, w3, #4                   // (if the card counts the CRC in, which Linux says
        cmp w2, w3                       // it doesn't unless CMD_CRC_FWD: a frame of 1514
        csel w2, w3, w2, hi              // bytes still is one; what is longer than that
        add x1, x1, #2                   // without it is cut short, and `tcp` drops it)
        rput
2:      add w7, w7, #1
        str w7, [x16, #DMA_CONS_INDEX_R] // the buffer is the card's again (`rput` has read it:
                                         // a store leaves a core only once the loads before
                                         // it have their bytes; virtio.s relies on the same)
        b 1b
9:      ret

// txgo: the frame of x2 bytes (1 to 1536) that this processor has built at TXF, where
// `txbuf` said, goes out. With the transmit ring ours (TXLOCK): the next descriptor, of
// 256 in a circle, says what it is (the length, QTAG 0x3f, SOP, EOP, and the card appends
// the CRC; it also pads what is shorter than 60 bytes); the frame is copied into that
// descriptor's buffer (where that is, `nicinit` has told the card: the word is neither
// read back nor written again; we find the buffer as the file's head says), 16 bytes at a
// time from the last down, so up to 16 bytes behind the frame are read and written too;
// the count of frames put in moves on, and the ring is free for the next. While
// another processor has the ring, or the card still has all 256 buffers: wait. Whoever
// waits sees to the frames that come meanwhile (`bdrain`), and then calls again: by going
// back to the `bl` that brought it here, which is how this is to be called.
// Keeps x0-x15 and x18 up, but x19: that has the count of frames meanwhile, and is what
// `txbuf` says after, whatever it was. Clobbers x16, x17 and v0 (the copy's 16 bytes);
// where it waits, v1-v7 and the flags too (`bdrain`).
// The lock: taken with `ldaxr`/`stlxr`, given back with `stlr`: what the last one to hold it
// did (the card's count of frames put in is read after it wrote it) comes before what we do.
// TXF is one bit, which the copy's count has lost when it is done (`tbnz`), and from what
// the count is then, TXF - 16, with GENET's upper half the card's count of frames is still
// within a `str`'s reach.
.if TXF != 1 << 13 || MAXCPU != 4 || CPUBSS != 0x200000 || SHARED >= CPUBSS
  .error "genet.s: `txgo` counts on TXF, and on the card's block 8 MiB behind the BSS that x26 is in (start.s)"
.endif
.if TEST
vtxgo:
.else
txgo:
.endif
0:      ldaxr w16, [x26]                 // TXLOCK (x26's first)
        cbnz w16, txwait
        stlxr w16, w26, [x26]            // (not 0)
        cbnz w16, 0b
        movz x16, #GENET_HI, lsl #16
        movk x16, #TDMA
        ldr w17, [x16, #DMA_CONS_INDEX_T]
        ldr w19, [x16, #DMA_PROD_INDEX_T]
        sub w17, w19, w17                // frames the card still has (16 bits of each count):
        tbnz w17, #8, 3f                 // 256 is all of them, and there are never more
        add x17, x16, w19, uxtb #2       // the next one's descriptor: which, the count's low 8
        add x17, x17, w19, uxtb #3       // bits say; 12 bytes each (the first 3 KiB of TDMA)
        mov w16, #0x7fc0
        orr w16, w16, w2, lsl #16
        str w16, [x17]
        and x17, x26, #-CPUBSS           // Its buffer: from the first processor's BSS (x26 is
        bfi x17, x19, #11, #8            // in it) 8 MiB on is the block (start.s), and in its
        add x17, x17, #0x880 - (TXF >> 12), lsl #12 // second 512 KiB a buffer each 2 KiB
        bic x16, x2, #15                 // (`nicinit`). Less TXF: x16, TXF + how far into the
        add x16, x16, #TXF               // frame, is then the same from x28 and from there.
1:      ldr q0, [x28, x16]               // The copy: from the frame's last 16 bytes
        str q0, [x17, x16]
        sub x16, x16, #16                // down to its first (below TXF, bit 13 is off)
        tbnz x16, #13, 1b
        add w19, w19, #1                 // (the count as we found it: the ring is ours)
        movk x16, #GENET_HI, lsl #16     // (x16 was TXF - 16: that far into GENET now)
        dmb oshst                        // (the frame and its descriptor first: writel)
        str w19, [x16, #TDMA + DMA_PROD_INDEX_T - (TXF - 16)]
        stlr wzr, [x26]                  // TXLOCK
        // falls through: x19 is the caller's again

// txbuf: x19 = where to build the next frame to send: 2 KiB of this processor's own (TXF),
// the same every time. That is memory like any other, which the card's block is not (it
// is not cached), and nobody else's: no lock, no waiting, and nothing of the card's is
// touched until `txgo` copies the frame there. Keeps every other register and the flags.
.if TEST
vtxbuf:
.else
txbuf:
.endif
        add x19, x28, #TXF
        // falls through

// txkick: nothing to tell this card: `txgo` has.
.if TEST
vtxkick:
.else
txkick:
.endif
        ret

        // (`txgo`, where it must wait)
3:      stlr wzr, [x26]                  // No room: the ring is free while we wait
txwait: sub x30, x30, #4                 // (back to the caller's `bl txgo`, by way of the
        bdrainm                          // frames that have come: `bdrain`, poll.s, is here)
