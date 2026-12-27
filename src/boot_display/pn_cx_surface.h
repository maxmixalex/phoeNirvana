/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_SURFACE_H
#define PN_CX_SURFACE_H
/* CX 6.4 non-CAS. The linker gap ends exactly at the Ndless stage.
 * A legacy rotated screen can be square while the panel changes mode. */
#define PN_CX_FRONT_BASE 0x114cc000
#define PN_CX_FRONT_BYTES (320 * 320 * 2)
#define PN_CX_FRONT_CODE (PN_CX_FRONT_BASE + PN_CX_FRONT_BYTES)
/* Disjoint from the two one-shot routines and the coarse table. */
#define PN_CX_FLIP 0x114ff000
#define PN_CX_FRONT_TABLE 0x114ffc00
#ifndef __ASSEMBLER__
static int pn_cx_cached(unsigned fb) {
    /* Write-through needs no explicit clean. Retain write-back cleaning
     * for other display owners or if the L1 split was not installed. */
    if (fb != PN_CX_FRONT_BASE)
        return 1;
    const volatile unsigned* table = (const volatile unsigned*)PN_CX_FRONT_TABLE;
    return table[(PN_CX_FRONT_BASE >> 12) & 255] != (PN_CX_FRONT_BASE | 0xffa);
}
#endif
#endif
