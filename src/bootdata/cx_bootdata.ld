/* SPDX-License-Identifier: MIT */
ENTRY(pn_ptt_handler)
SECTIONS {
    . = 0x116c4000;
    .text : { KEEP(*(.entry)) *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    .end : { BYTE(0) }
    ASSERT(. <= 0x116c6000, "CX boot record driver overflow")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
