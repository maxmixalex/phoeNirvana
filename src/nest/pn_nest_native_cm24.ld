/* SPDX-License-Identifier: MIT */
ENTRY(pnnest_native_entry)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x116fe000;
 .text : { KEEP(*(.text.pnnest_native_entry)) *(.text*) *(.rodata*) } :text
 . = ALIGN(4096);
 .data : { *(.data*) } :data
 .bss (NOLOAD) : { __pnnest_bss_start = .; *(.bss*) *(COMMON) __pnnest_bss_end = .; } :data
 __pnnest_end = .;
 ASSERT(pnnest_native_entry == 0x116fe000, "Nest entry moved")
 ASSERT(__pnnest_end <= 0x11706000, "Nest exceeds explicit 32KiB reservation")
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
