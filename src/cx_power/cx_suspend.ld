ENTRY(pn_cx_suspend)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x11533000;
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
 ASSERT(__power_end <= 0x11536000, "CX power overlaps critical owner")
 /DISCARD/ : { *(.comment*) *(.ARM.attributes*) *(.ARM.exidx*) }
}
