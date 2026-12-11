ENTRY(pnlog_progress)
PHDRS { code PT_LOAD FLAGS(5); }
SECTIONS {
    . = 0x116d4000;
    .text : { KEEP(*(.text.pnlog_progress)) } :code
    __pnlog_progress_end = .;
    /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.note*) }
    ASSERT(. <= 0x116d5000, "log progress exceeds one reserved page")
}
