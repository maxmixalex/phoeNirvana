/* Keep the paired CM gateway's fixed request and window addresses.
 * The build relinks only the foreground poll and mount callback. */
SECTIONS {
  .pn_counts 0x1153ba94 (NOLOAD) : { KEEP(*(.pn_counts)) }
  .poll 0x1153bb00 : { KEEP(*(.pn_gate_aux)) KEEP(*(.pn_mount)) }
  ASSERT(SIZEOF(.pn_counts) == 8, "CM mount counter ABI changed")
  ASSERT(. <= 0x1153bd00, "CM polling code overlaps the ECC helper")
  /DISCARD/ : { *(.ARM.exidx*) *(.ARM.extab*) *(.comment*) *(.note*) }
}
