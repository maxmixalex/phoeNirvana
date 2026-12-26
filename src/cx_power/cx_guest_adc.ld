/* SPDX-License-Identifier: MIT */
ENTRY(cx_adc_probe)
SECTIONS {
    .probe 0x1153f400 : { KEEP(*(.cx.probe)) }
    .control 0x1153f480 : { KEEP(*(.cx.control)) }
    .text : { *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    ASSERT(. <= 0x1153ff00, "guest ADC module overflow")
    .state 0x1153ff00 : { KEEP(*(.cx.state)) }
    ASSERT(. <= 0x11540000, "guest ADC state overflow")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
