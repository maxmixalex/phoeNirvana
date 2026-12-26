ENTRY(pnr_service_entry)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  __pnr_code_base = DEFINED(PNR_CODE_ADDRESS) ? PNR_CODE_ADDRESS : 0x11e00000;
  . = __pnr_code_base;
  .text : { *(.text*) *(.rodata*) } :code
  . = ALIGN(4096);
  __pnr_code_end = .;
  __pnr_private_base = DEFINED(PNR_PRIVATE_ADDRESS) ? PNR_PRIVATE_ADDRESS : 0x11000000;
  . = __pnr_private_base;
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { __pnr_bss_start = .; *(.bss*) *(COMMON); __pnr_bss_end = .; } :data
  __pnr_private_end = ALIGN(4096);
  ASSERT(__pnr_private_end <= __pnr_private_base + 0xfb000, "resident private arena overlaps stack guard")
  ASSERT(__pnr_code_end <= __pnr_code_base + 0x10000, "resident code exceeds64KiB")
  /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.ARM.exidx*) *(.ARM.extab*) }
}
