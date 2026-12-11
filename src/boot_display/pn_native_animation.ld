OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(pnna_take)
SECTIONS {
 . = 0x116d5000;
 .text : { KEEP(*(.text.entry)) KEEP(*(.text.hooks)) KEEP(*(.text.pnna_lcd_dispatch)) KEEP(*(.text.pnna_error)) *(.text*) *(.rodata*) }
 . = ALIGN(8);
 .data : { *(.data*) }
 .bss : { *(.bss*) *(COMMON) }
 . = ALIGN(8); __pnna_end = .;
 ASSERT(pnna_take==0x116d5000,"entry moved")
 ASSERT(__pnna_end<=0x116d6600,"animation code/state leaves no guard before transient frame")
 /DISCARD/ : { *(.comment) *(.note*) *(.ARM.attributes) *(.ARM.exidx*) *(.ARM.extab*) }
}
