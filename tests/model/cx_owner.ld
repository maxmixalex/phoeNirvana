/* The stock task and the private resident share only these SI-3 gateway pages. */
ENTRY(pnsg_enter)
SECTIONS {
    . = 0x13200000;
    .text : { *(.text*) *(.rodata*) }
    .data : { *(.data*) *(.got*) }
    ASSERT(. <= 0x13201000, "gateway code exceeds first page")
    .payload 0x13201000 (NOLOAD) : { *(.bss.pnsg_payload) }
    .request 0x13203000 (NOLOAD) : { *(.bss.pnsg_request) }
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
    ASSERT(SIZEOF(.payload) == 8192 && SIZEOF(.request) == 40, "unexpected mailbox")
    ASSERT(. <= 0x13204000, "gateway exceeds four pages")
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
