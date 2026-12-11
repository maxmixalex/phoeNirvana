ENTRY(pnr_service_entry)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  . = 0x11e00000;
  .text : { *(.text*) *(.rodata*) } :code
  . = ALIGN(4096);
  __pnr_code_end = .;
  . = 0x11000000;
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { __pnr_bss_start = .; *(.bss*) *(COMMON); __pnr_bss_end = .; } :data
  __pnr_private_end = ALIGN(4096);
  ASSERT(__pnr_private_end <= 0x110fb000, "resident private arena overlaps stack guard")
  ASSERT(__pnr_code_end <= 0x11e10000, "resident code exceeds64KiB")
  /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.ARM.exidx*) *(.ARM.extab*) }
}
