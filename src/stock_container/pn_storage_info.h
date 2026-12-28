/* SPDX-License-Identifier: MIT */
#ifndef PN_STORAGE_INFO_H
#define PN_STORAGE_INFO_H
#include <stdint.h>
/* In the last page shared between the guest and the single REL service.
 * The resident owns these values. Never authorize a write from this copy. */
struct pn_storage_info {
    uint32_t sparse, physical_bytes, host_free_bytes, host_total_bytes;
    uint32_t write_budget, low_space;
    uint32_t extent_budget; /* complete new extents available before the hard limit */
};
#ifndef PN_STORAGE_MAP
#define PN_STORAGE_MAP ((volatile uint32_t*)(uintptr_t)0x1153bec0u)
#endif
#ifndef PN_STORAGE_INFO
#define PN_STORAGE_INFO ((volatile struct pn_storage_info*)(uintptr_t)0x1153bf80u)
#endif
#endif
