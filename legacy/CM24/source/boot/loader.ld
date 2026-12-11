ENTRY(_start)
SECTIONS {
    . = 0;
    .text : { KEEP(*(.start)) *(.text*) *(.rodata*) }
    .data : { *(.data*) }
    .bss : { *(.bss*) *(COMMON) }
    __image_end = .;
    /DISCARD/ : { *(.comment) *(.ARM.exidx*) *(.ARM.extab*) *(.note*) }
}
ASSERT(SIZEOF(.data) == 0, "PIC PRG must have no mutable global data")
ASSERT(SIZEOF(.bss) == 0, "PIC PRG must have no BSS")
