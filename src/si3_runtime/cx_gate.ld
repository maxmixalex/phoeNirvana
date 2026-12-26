/* Identical guest/resident mapping. Ends before logger and display at 0x1153c000. */
ENTRY(pnsi_register_disk)
SECTIONS {
    . = 0x11538000;
    .text : { *(.text*) }
    /* The prelinked close, Nest, and capacity bindings retain their ABI. */
    .pn_tail 0x11538b48 : { *(.pn_tail) }
    .rodata 0x11538ed8 : { *(.rodata*) }
    .data : { *(.data*) *(.got*) }
    ASSERT(. <= 0x11539000, "CX gateway code exceeds first page")
    .payload 0x11539000 (NOLOAD) : { *(.bss.pnsg_payload) }
    .request 0x1153b000 (NOLOAD) : { *(.bss.pnsg_request) }
    .bss (NOLOAD) : { *(.bss*) *(COMMON) }
    /* Shared mailbox ends below the 4th page's interrupt trampoline. */
    .pn_irq_text : { *(.pn_irq_text) }
    .pn_mount 0x1153b540 : { *(.pn_mount) }
    .pn_counts 0x1153b5f8 (NOLOAD) : { *(.pn_counts) }
    .pn_gate_aux 0x1153b600 : { *(.pn_gate_aux) }
    .pn_doc_data (NOLOAD) : { *(.pn_doc_data) }
    ASSERT(pnsg_payload == 0x11539000 && SIZEOF(.payload) == 8192, "unexpected CX payload ABI")
    ASSERT(pnsg_request == 0x1153b000 && SIZEOF(.request) == 40, "unexpected CX request ABI")
    ASSERT(. <= 0x1153c000, "CX mailbox collides with display/log reservation")
    /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
