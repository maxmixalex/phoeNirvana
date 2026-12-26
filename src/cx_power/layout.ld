/* SPDX-License-Identifier: MIT */
ENTRY(main)
SECTIONS {
 . = 0;
 .text : { KEEP(*(.start)) *(.text*) *(.rodata*) }
 .data : { *(.data*) *(.got*) }
 .bss : { *(.bss*) *(COMMON) }
 /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.ARM.attributes) *(.comment) *(.note*) }
}
ASSERT(SIZEOF(.data) == 0, "PRG must not contain absolute GOT or static data")
ASSERT(SIZEOF(.bss) == 0, "PRG must not require BSS initialization")
