ENTRY(pw_start)
SECTIONS {
 . = 0;
 .text : { KEEP(*(.warm)) *(.text*) *(.rodata*) }
 ASSERT(. <= 0x9000, "warm layout exceeds code budget")
 . = 0x18000;
 .bss (NOLOAD) : { *(.bss*) *(COMMON) }
 ASSERT(. <= 0x1e000, "warm state overlaps stack")
 .data : { *(.data*) *(.got*) }
 ASSERT(SIZEOF(.data)==0, "warm execution requires position independent data")
 /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
