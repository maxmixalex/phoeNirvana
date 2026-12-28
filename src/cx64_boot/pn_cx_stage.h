/* SPDX-License-Identifier: MIT
 * PNST uses a fixed tag per guest and diagnostic layout, independent of
 * unit, original OS and launcher UI revision. */
#ifndef PN_CX_STAGE_H
#define PN_CX_STAGE_H
#define PN_STAGE_RECORD_ADDRESS 0x90030f00
#ifdef PN_CX_SRAM
unsigned pn_cx_selected_os(void);
#define PN_STAGE_BUILD_TAG0 pn_cx_selected_os()
#else
/* Reference guest only. The desktop linker binds the two runtime readers
 * (trace and suspend) to the same PNOS key as the launcher. */
#define PN_STAGE_BUILD_TAG0 0x1d064074
#endif
#define PN_STAGE_BUILD_TAG1 0x43580038
#endif
