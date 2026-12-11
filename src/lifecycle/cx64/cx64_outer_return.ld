ENTRY(pnret_cx64_outer_entry)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
    . = 0x12221000;
    .text : { KEEP(*(.text.entry)) KEEP(*(.text.pnret_cx64_watchdog_*)) *(.text*) KEEP(*(.rodata.variant)) *(.rodata*) } :code
    . = ALIGN(16);
    .data : { *(.data*) } :data
    .bss : { *(.bss*) *(COMMON) } :data
    __pnret_outer_end = .;
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(pnret_cx64_outer_entry == 0x12221000, "native outer entry moved")
ASSERT(__pnret_outer_end <= 0x12222000, "native outer coordinator exceeds one page")
