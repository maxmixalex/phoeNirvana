/* SPDX-License-Identifier: MIT */
ENTRY(pnbc_cm24_enabled)
PHDRS { text PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x1170b000;
 .text : { *(.text*) *(.rodata*) } :text
 . = ALIGN(4096);
 .data : { *(.data*) } :data
 .bss (NOLOAD) : { *(.bss*) *(COMMON) } :data
 __pnbc_end = .;
 ASSERT(__pnbc_end <= 0x1170ee00, "Browser exceeds its 16KiB slot and 512-byte guard")
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
