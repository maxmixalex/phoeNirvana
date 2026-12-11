ENTRY(pnmp_archive_allocate)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  PROVIDE(__pnmp_start = 0x116d4000);
  PROVIDE(__pnmp_limit = 0x116d6000);
  . = __pnmp_start;
  .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } :code
  . = ALIGN(4);
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { *(.bss*) *(COMMON) } :data
  . = ALIGN(4);
  __pnmp_end = .;
  ASSERT(__pnmp_limit - __pnmp_start == 8192, "native OOM diagnostic requires two pages")
  ASSERT(__pnmp_end <= __pnmp_limit, "native OOM diagnostic exceeds two pages")
  /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.attributes*) *(.ARM.exidx*) }
}
