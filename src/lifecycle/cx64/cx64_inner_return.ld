ENTRY(pnret_cx64_inner_probe)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x12224000;
    .text : { KEEP(*(.text.entry)) *(.text*) KEEP(*(.rodata.variant)) *(.rodata*) } :code
    . = ALIGN(16);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) *(COMMON) } :data
    __pnret_inner_end = .;
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(pnret_cx64_inner_probe == 0x12224000, "native inner entry moved")
ASSERT(__pnret_inner_end <= 0x12226000, "native inner backend exceeds two pages")
