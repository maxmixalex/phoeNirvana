/* SPDX-License-Identifier: MIT */
ENTRY(pn_prepare_file_devices)
SECTIONS
{
    . = 0x1153c000;
    .prepare : { KEEP(*(.pnlog.prepare)) }
    .mount 0x1153c400 : { KEEP(*(.pnlog.mount)) }
    .close 0x1153c500 : { KEEP(*(.pnlog.close)) }
    .text : { *(.text .text.*) *(.rodata .rodata.*) }
    .state 0x1153cff0 : { KEEP(*(.pnlog.state)) }
    .data : { *(.data .data.*) }
    .bss : { *(.bss .bss.* COMMON) }
    ASSERT(pnlog_raw_close == 0x1153c500, "unexpected raw close ABI")
    ASSERT(SIZEOF(.state) == 12, "unexpected log state ABI")
    ASSERT(. <= 0x1153d000, "log device exceeds reserved page")
    /DISCARD/ : { *(.comment*) *(.note*) *(.ARM.exidx*) *(.ARM.extab*) }
}
