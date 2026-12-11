ENTRY(pnret_cm24_settings)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x116c2000;
    .text : { *(.text*) *(.rodata*) } :code
    . = ALIGN(16);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) *(COMMON) } :data
    __pnret_end = .;
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(__pnret_end <= 0x116c3000, "native return module exceeds its page")
