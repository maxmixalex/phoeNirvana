/* Identical guest/resident mapping. Ends before logger and display at 0x1153c000. */
ENTRY(pnsi_register_disk)
SECTIONS {
    . = 0x11538000;
    .text : { *(.text*) *(.rodata*) }
    .data : { *(.data*) *(.got*) }
    ASSERT(. <= 0x11539000, "CX gateway code exceeds first page")
    .payload 0x11539000 (NOLOAD) : { *(.bss.pnsg_payload) }
    .request 0x1153b000 (NOLOAD) : { *(.bss.pnsg_request) }
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
    /* Shared mailbox ends below the 4th page's interrupt trampoline. */
    .pn_irq_text : { *(.pn_irq_text) }
    ASSERT(pnsg_payload == 0x11539000 && SIZEOF(.payload) == 8192, "unexpected CX payload ABI")
    ASSERT(pnsg_request == 0x1153b000 && SIZEOF(.request) == 40, "unexpected CX request ABI")
    ASSERT(. <= 0x1153c000, "CX mailbox collides with display/log reservation")
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
