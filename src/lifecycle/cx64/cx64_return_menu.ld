ENTRY(pnret_cx64_settings)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x12220000;
    .text : { *(.text*) *(.rodata*) } :code
    . = ALIGN(16);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) *(COMMON) } :data
    __pnret_end = .;
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(__pnret_end <= 0x12221000, "native return module exceeds its page")
