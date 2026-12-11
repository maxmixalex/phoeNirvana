ENTRY(pnr_phys_start)
SECTIONS {
    . = 0x11e10000;
    .text : { *(.text*) *(.rodata*) }
    .data : { *(.data*) }
    . = 0x110d0000;
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(SIZEOF(.data) == 0, "Probe initialized-data layout unsupported")
ASSERT(SIZEOF(.text) <= 0x10000, "Probe code bound")
ASSERT(SIZEOF(.bss) <= 0x1000, "Probe private context bound")
