/* One flat system. The code is position-independent: the firmware of a Pi puts it at
   0x80000, QEMU's virt at 0x40080000. .text holds instructions and nothing else.
   Behind .text, the system's read-only data (`robase`), which ends at DESC: `sysend`, the
   system's last byte (make: $(B)/system.bin). k15's tools/mkimage.py puts the image's own part
   there: the descriptor (whose ROLAST and BSSOFF tell start.s how much to move, and where the
   BSS is), the key, the certificate chain, the site. */
ENTRY(_start)
SECTIONS {
  . = 0x80000;
  .text : { *(.text.start) *(.text*) }
  codend = .;
  .data : { *(.rodata*) *(.data*) }
  sysend = .;
  ASSERT(!(robase & 7), "start.s moves and zeroes qwords: robase is to be 8-aligned")
  ASSERT(DESC == sysend, "the descriptor begins where the system ends (os.s: DESC is the last of .rodata)")
  ASSERT(sysend + 8 <= 0x200000, "start.s reads the descriptor's first qword in the code's 2 MiB block (efi.s cleans that one)")
  /DISCARD/ : { *(*) }
}
