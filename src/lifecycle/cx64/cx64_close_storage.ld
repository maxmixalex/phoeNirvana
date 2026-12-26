/* Same-CPU CX model. Guest-only calls after the resident page-table reservation. */
ENTRY(pn_cx_close_storage)
SECTIONS {
    . = 0x116d0000;
    .text : {
        KEEP(*(.text.close_storage))
        KEEP(*(.text.pnlog_cx64_close_stream))
        *(.text .text.*)
        *(.rodata .rodata.*)
    }
    .data : { *(.data .data.*) }
    .bss (NOLOAD) : { *(.bss .bss.* COMMON) }
    close_end = .;
    ASSERT(close_end <= 0x116e0000, "CX storage close exceeds guest reservation")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) }
}
