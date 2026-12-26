ENTRY(pn_compressed_sram)
SECTIONS {
 . = 0xa4000000;
 .text : { *(.start) *(.text*) *(.rodata*) }
 .data : { *(.data*) *(.got*) }
 . = ALIGN(4);
 __bss_start = .;
 .bss : { *(.bss*) *(COMMON) }
 . = ALIGN(4);
 __bss_end = .;
 ASSERT(. <= 0xa400d000, "transition exceeds SRAM")
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
