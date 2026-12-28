/* SPDX-License-Identifier: MIT */
ENTRY(pn_cx_lcd_probe)
SECTIONS {
    .suspend (0x114ff100 + pn_surface_shift) (NOLOAD) : { *(.suspend) }
    ASSERT(. <= 0x114ffc00 + pn_surface_shift, "LCD state overlaps the page table")
    .probe 0x1153d000 : { KEEP(*(.cx.probe)) *(.text.cx_wait_ticks) *(.text.pn_cx_cached) }
    .control 0x1153d100 : { KEEP(*(.cx.control)) }
    .bind 0x1153d230 : { KEEP(*(.cx.bind)) }
    .present 0x1153d300 : { KEEP(*(.cx.present)) }
    .cursor 0x1153d400 : { KEEP(*(.cx.cursor)) }
    .text : { *(.text .text.*) *(.rodata .rodata.*) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    ASSERT(. <= 0x1153eb00, "guest display module overflow")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
