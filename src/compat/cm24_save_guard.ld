ENTRY(pn34_save_guard)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS
{
  . = 0x1153b000;
  .text : { *(.text*) *(.rodata*) } :code
  . = ALIGN(4);
  __pn34_save_end = .;
  ASSERT(__pn34_save_end <= 0x1153c000, "save guard exceeds reserved compatibility page")
  ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "save guard must be stateless")
  /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.attributes*) }
}
