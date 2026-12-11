OUTPUT_ARCH(arm)
ENTRY(pncp_decode)
MEMORY { SRAM (rwx) : ORIGIN = 0xA4000000, LENGTH = 128K }
SECTIONS {
 .text : { *(.text.pncp_decode) *(.text*) *(.rodata*) } > SRAM
 .data : { *(.data*) } > SRAM
 .bss (NOLOAD) : { . = ALIGN(8); __bss_start = .; *(.bss*) *(COMMON) __bss_end = .; } > SRAM
 __component_end = .;
 __stack_bottom = ORIGIN(SRAM) + LENGTH(SRAM) - 8192;
 __stack_top = ORIGIN(SRAM) + LENGTH(SRAM);
 ASSERT(__component_end <= __stack_bottom, "decoder and 8 KiB stack exceed 128 KiB SRAM")
 /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
