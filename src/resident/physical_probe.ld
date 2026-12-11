ENTRY(pnr_phys_start)
SECTIONS {
    . = 0x11e10000;
    .text : { *(.text*) *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "Probe must use explicit diagnostic arena")
ASSERT(. <= 0x11e20000, "Probe code bound")
