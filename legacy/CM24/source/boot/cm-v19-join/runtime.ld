OUTPUT_FORMAT("elf32-littlearm")
OUTPUT_ARCH(arm)
ENTRY(pn_cx_pre_mmu)
SECTIONS {
 . = __CX_PREMMU_BASE;
 __module_start = .;
 .text : { *(.text*) *(.rodata*) }
 __text_end = .;
 . = ALIGN(8);
 .data : { *(.data*) }
 .bss (NOLOAD) : { *(.bss*) *(COMMON) }
 __module_end = .;
 /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) *(.ARM.exidx*) *(.ARM.extab*) }
}
ASSERT(__module_end <= __CX_PREMMU_BASE + 0x1000, "pre-MMU page overflow");
