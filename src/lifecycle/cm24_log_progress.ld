ENTRY(pnlog_progress)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x116d4000;
    .text : {
        KEEP(*(.text.pnlog_progress))
        __pnlog_progress_end = .;
        KEEP(*(.text.pnlog_erase_entry))
        *(.text*) *(.rodata*)
    } :code
    __pnlog_module_end = .;
    .data : { *(.data*) } :code
    .bss : { *(.bss*) *(COMMON) } :code
    /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.note*) }
    ASSERT(. <= 0x116d5000, "log progress exceeds one reserved page")
    ASSERT(SIZEOF(.data) == 0 && SIZEOF(.bss) == 0, "log helper must not own state")
}
