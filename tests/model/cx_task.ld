ENTRY(start)
SECTIONS {
 . = 0x13c00000;
 .text : { *(.entry) *(.text*) *(.rodata*) }
 .data : { *(.data*) *(.got*) }
 .bss : { *(.bss*) *(COMMON) }
 ASSERT(. < 0x13c0fff0, "GUI task exceeds reserved model RAM")
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
