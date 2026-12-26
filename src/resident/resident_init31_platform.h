#ifndef PHOE_RESIDENT_INIT31_PLATFORM_H
#define PHOE_RESIDENT_INIT31_PLATFORM_H
#include "resident_stock31_platform.h"
/* Initialization entries are separate from the physical metadata interface. */
#if PNR_STOCK31_SELECTION == 0x102dc6b0u
#define PNR31_VFS_INIT 0x1036d870u
#define PNR31_REL_INIT 0x10394e78u
#elif PNR_STOCK31_SELECTION == 0x102f0a10u || PNR_STOCK31_SELECTION == 0x103b1860u
#ifndef PNR31_VFS_INIT
#error Exact_CX_VFS_initialization_binding_required
#endif
#ifndef PNR31_REL_INIT
#error Exact_CX_REL_initialization_binding_required
#endif
#ifndef PN_STOCK31_SIGNATURE
#error Exact_CX_REL_operations_binding_required
#endif
#if PN_STOCK31_SIGNATURE != PNR_STOCK31_SELECTION
#error Inconsistent_CX_original_platform_selection
#endif
#endif
#endif
