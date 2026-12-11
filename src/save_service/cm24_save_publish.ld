ENTRY(pn34_save_guard)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
  PROVIDE(__pnsp_limit = 0x116d1000);
  . = 0x116cc000;
  .text : { *(.text*) *(.rodata*) } :code
  . = ALIGN(4);
  __pnsp_code_end = .;
  .data : { *(.data*) } :data
  .bss (NOLOAD) : { *(.bss*) *(COMMON) } :data
  . = ALIGN(4);
  __pnsp_end = .;
  ASSERT(__pnsp_end <= __pnsp_limit, "native save publication exceeds assigned pages")
  /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.attributes*) *(.ARM.exidx*) }
}
