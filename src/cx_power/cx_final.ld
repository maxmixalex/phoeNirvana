ENTRY(cx_final)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x11536000;
 .text : { KEEP(*(.cx.final)) *(.text*) *(.rodata*) } :text
 . = ALIGN(4);
 .data : { *(.data*) } :data
 .bss : { *(.bss*) *(COMMON) } :data
 ASSERT(. <= 0x11537fc0, "critical owner overlaps launcher handoff")
 /DISCARD/ : { *(.comment*) *(.ARM.attributes*) *(.ARM.exidx*) }
}
