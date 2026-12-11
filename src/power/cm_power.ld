ENTRY(pn_cm_power_capture)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x116fc000;
 .text : { *(.text*) *(.rodata*) } :text
 . = ALIGN(4);
 .data : { *(.data*) } :data
 . = ALIGN(4);
 .bss : { *(.bss*) *(COMMON) } :data
 . = ALIGN(8);
 .power_stack (NOLOAD) : {
  __power_stack_bottom = .;
  . += 1024;
  __power_stack_top = .;
 } :data
 __power_end = .;
 ASSERT(__power_end <= 0x116fe000, "CM power module exceeds its explicit 8KiB reservation")
 /DISCARD/ : { *(.comment*) *(.ARM.attributes*) *(.ARM.exidx*) }
}
