ENTRY(pnbr_cm24_startup)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x116d2000;
 .text : { *(.text*) *(.rodata*) } :text
 . = ALIGN(4096);
 .data : { *(.data*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 . = ALIGN(4); __pnbr_body_end = .;
 .pnnest_handoff 0x116d3dc0 (NOLOAD) : { KEEP(*(.pnnest_handoff)) } :data
 __pnbr_end = SIZEOF(.pnnest_handoff) ? ADDR(.pnnest_handoff) + SIZEOF(.pnnest_handoff) : __pnbr_body_end;
 ASSERT(!SIZEOF(.pnnest_handoff) || SIZEOF(.pnnest_handoff) == 576, "retained Nest slot ABI")
 ASSERT(!SIZEOF(.pnnest_handoff) || __pnbr_body_end <= 0x116d3dc0, "retained Nest overlaps startup state")
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
 ASSERT(__pnbr_end <= 0x116d4000, "startup recovery reservation exceeded")
}
