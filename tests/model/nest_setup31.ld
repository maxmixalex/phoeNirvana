/* SPDX-License-Identifier: MIT — isolated component placement only. */
ENTRY(pnnest_setup31)
PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); }
SECTIONS {
 . = 0x11e08000; .text : { *(.text*) *(.rodata*) } :code
 . = 0x11009000; .data : { *(.data*) } :data
 .bss (NOLOAD) : { *(.bss*) *(COMMON); } :data
 /DISCARD/ : { *(.comment) *(.ARM.attributes) *(.ARM.exidx*) *(.ARM.extab*) }
}
