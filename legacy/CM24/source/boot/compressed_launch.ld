#include "pn_sram_layout.h"
OUTPUT_ARCH(arm)
ENTRY(pn_compressed_sram)
MEMORY { SRAM (rwx) : ORIGIN = PN_SRAM_STAGE, LENGTH = PN_SRAM_STATIC_LIMIT - PN_SRAM_STAGE }
SECTIONS {
 .text : { KEEP(*(.start)) *(.text*) *(.rodata*) } > SRAM
 .data : { *(.data*) } > SRAM
 .bss (NOLOAD) : { . = ALIGN(8); __bss_start = .; *(.bss*) *(COMMON) __bss_end = .; } > SRAM
 ASSERT(pn_compressed_final_end - pn_compressed_final_begin <= 0x100, "final trampoline overlaps DRAM boot context")
 ASSERT(PN_SRAM_WORK_BASE + PN_SRAM_WORK_BYTES == PN_SRAM_WORK_END, "inconsistent SRAM ownership extent")
 ASSERT(PN_SRAM_WORK_BASE <= PN_SRAM_STAGE, "SRAM stage precedes owned window")
 ASSERT(__bss_end <= PN_SRAM_STATIC_LIMIT, "SRAM image overlaps the reserved stack/status region")
 ASSERT(PN_SRAM_STATIC_LIMIT == PN_SRAM_STACK - PN_SRAM_STACK_BYTES, "reserved SRAM stack size changed")
 ASSERT(PN_SRAM_STACK == PN_SRAM_STATUS, "SRAM status must follow descending stack")
 ASSERT(PN_SRAM_STATUS + PN_SRAM_STATUS_BYTES <= PN_BOOT_CONTEXT_SRAM, "SRAM status overlaps saved context")
 ASSERT(PN_BOOT_CONTEXT_SRAM + PN_BOOT_CONTEXT_BYTES <= PN_BOOT_RECORD, "saved context overlaps final boot record")
 ASSERT(PN_BOOT_RECORD + PN_BOOT_RECORD_BYTES <= PN_SRAM_WORK_END, "boot record exceeds verified SRAM window")
 /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
