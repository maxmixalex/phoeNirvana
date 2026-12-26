/* SPDX-License-Identifier: MIT */
ENTRY(cx_backlight_control)
SECTIONS {
    .control 0x116c1000 : { KEEP(*(.cx.control)) }
    .text : { *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    .idle 0x116c1ff0 : { KEEP(*(.cx.idle)) }
    ASSERT(. <= 0x116c2000, "backlight adapter overflow")
    .panel 0x116c2000 : { KEEP(*(.cx.panel)) }
    ASSERT(. <= 0x116c3000, "panel state overflow")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
