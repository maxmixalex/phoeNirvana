/* SPDX-License-Identifier: MIT */
#include "../stock_container/pn_storage_info.h"

extern uint32_t pn_native_free_bytes(void);

/* Only used by NavNet's PUT admission and node information, and by the
 * native low-storage notice. REL still owns the volume, including reads,
 * frees and rewrites that do not require another host allocation. */
__attribute__((target("arm"))) uint32_t pn_transfer_free(void) {
    uint32_t available = pn_native_free_bytes();
    volatile const struct pn_storage_info* info = PN_STORAGE_INFO;
    if (info->sparse) {
        /* UINT32_MAX means even filling all remaining holes will fit. */
        uint32_t budget = info->host_total_bytes ? info->write_budget : 0;
        if (budget < available)
            available = budget;
    }
    return available;
}
