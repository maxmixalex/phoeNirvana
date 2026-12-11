ENTRY(pn34_save_probe)
PHDRS
{
  code PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS
{
  . = 0x1153b000;
  .text : { *(.text*) *(.rodata*) } :code
  . = ALIGN(4);
  .data : { *(.data*) } :data
  .bss : { *(.bss*) *(COMMON) } :data
  __pn34_save_end = .;
  ASSERT(__pn34_save_end <= 0x1153c000, "compatibility blob exceeds the reserved page")
  /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.attributes*) }
}
