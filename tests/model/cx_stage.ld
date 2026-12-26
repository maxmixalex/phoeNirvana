/* SPDX-License-Identifier: MIT */
ENTRY(run)
SECTIONS {
 . = 0x13c00000;
 .text : { KEEP(*(.entry)) *(.text*) *(.rodata*) }
 .data : { *(.data*) *(.got*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
ASSERT(. < 0x13c0fff0, "stage probe overlaps return")
