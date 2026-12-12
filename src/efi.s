// efi.s: `efi` — the PLAT=hz image started by UEFI firmware from a disk, with no kernel
// before it (tools/efidisk.py makes the disk, EFI=1 tools/run-hz.sh runs it; hzstart.s has
// the PE header that tells the firmware what to do with the file). os.s takes this file
// last: EDK2 lets nothing of an image's first page, its headers', be executed (and nothing
// of its code be written), so `efi` lies beyond that page. (The file is not signed:
// firmware that has Secure Boot on refuses it.)
.if . - shaconst < 0x1000
  .error "efi is in the image's first page"
.endif

// efi: the image's entry as an EFI application. Takes x0 = the image's handle, x1 = the
// system table, x30 = back into the firmware; the firmware's stack; its MMU on (all memory
// at its own address), its interrupts and its drivers at work.
// Where hzstart.s could not go on it returns EFI_LOAD_ERROR, with nothing changed, and the
// firmware looks for something else to start: an image that is not on a 2 MiB boundary
// (BASE is the one below `_start`, and what the firmware gave us begins at `_start`), or
// not in EL1.
// Else it never returns. ExitBootServices: the firmware stops its cards and its timer, and
// leaves the machine to us. It wants the key of the memory map as it is now, so
// GetMemoryMap comes first (the map itself, which nobody reads, into 32 KiB of the
// firmware's stack), and a key that is no longer the newest is refused: once more.
// Then no interrupts, the MMU and the data cache off, and on to `apstart` in the state a
// kexec enters it: x0 = SCTLR_EL1, bit 0 clear. With the cache off memory is read around
// it, and the firmware wrote the file through it: so the code's block is cleaned before
// (64 bytes a line, as hzstart.s has it; of the data, `apstart` reads the descriptor's
// first qword before it cleans the rest: it lies in this block too, right behind the code).
// As long as the firmware's page tables are on, nothing of the image is written, and
// nothing of it executed but this routine: see above.
efi:    adr x9, _start
        mrs x10, CurrentEL
        tst x9, #0x1fffff
        ccmp x10, #4, #0, eq             // EL1
        b.ne 9f
.ifdef DEBUG
        dbg 'e'
.endif
        mov x19, x0
        ldr x20, [x1, #0x60]             // the boot services
        sub sp, sp, #8, lsl #12
1:      mov x0, sp                       // GetMemoryMap: the map's length (the buffer's, first),
        mov x1, #0x8000 - 16
        str x1, [x0]
        add x1, sp, #16                  // the map,
        add x2, sp, #8                   // its key,
        mov x3, x1                       // a descriptor's length, and its version (into the
        mov x4, x1                       // map: before it or over it, the map is nobody's)
        ldr x5, [x20, #0x38]
        blr x5
        mov x0, x19                      // ExitBootServices: our handle, the key
        ldr x1, [sp, #8]
        ldr x5, [x20, #0xe8]
        blr x5
        cbnz x0, 1b
        msr daifset, #15
        adr x9, _start
2:      dc cvac, x9                      // BASE's block, a line at a time
        add x9, x9, #64
        tst x9, #0x1fffff
        b.ne 2b
        dsb sy
        mrs x0, sctlr_el1
        and x0, x0, #-8                  // M and C off (and A, which nobody needs)
        msr sctlr_el1, x0
        isb
        b apstart
9:      mov x0, #0x8000000000000001      // EFI_LOAD_ERROR
        ret
