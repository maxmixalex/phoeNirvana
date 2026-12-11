ENTRY(pnsi_register_disk)
MEMORY { RESERVED (rwx) : ORIGIN = 0x11538000, LENGTH = 16K }
SECTIONS {
 .text : { *(.text*) *(.rodata*) } > RESERVED
 .data : { *(.data*) } > RESERVED
 .bss (NOLOAD) : { . = ALIGN(8); *(.bss*) *(COMMON) } > RESERVED
 . = ALIGN(8);
 __pnsi_end = .;
 ASSERT(__pnsi_end <= 0x1153c000, "SI2 module exceeds reserved memory")
}
