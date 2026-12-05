/* One flat image. The code is position-independent: the firmware of a Pi puts it at
   0x80000, QEMU's virt at 0x40080000. .text holds instructions and nothing else. */
ENTRY(_start)
SECTIONS {
  . = 0x80000;
  .text : { *(.text.start) *(.text*) }
  codend = .;
  .data : { *(.rodata*) *(.data*) }
  imgend = .;
  /* For start.s, which moves the data (`robase` to `imgend`) to the 2 MiB block behind the
     one the image is in: the offset of the data's last qword, and how far behind the
     image's block's start the next free block is (the BSS). */
  rolast = (imgend - robase - 1) & ~7;
  bssoff = 0x200000 + ALIGN(imgend - robase, 0x200000);
  ASSERT(!(robase & 7), "start.s moves and zeroes qwords: robase is to be 8-aligned")
  /DISCARD/ : { *(*) }
}
