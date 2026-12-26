/* SPDX-License-Identifier: MIT */
#include "monitor.h"
static uint32_t word(uint32_t addr) {
    return *(volatile const uint32_t*)(uintptr_t)addr;
}
int cx_read_levels(uint32_t signature, struct cx_levels* levels) {
    if (!levels || signature != 0x103b1860 || word(0x10000020) != signature)
        return CX_UNSUPPORTED;
    /* Filter 2 and filter 3 share the same table on this OS. */
    static const uint32_t table[CX_FILTERS] = {0x1128edfc, 0x1128ee34, 0x1128ee6c, 0x1128ee6c,
                                               0x1128eea4};
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        if (word(0x11369d60 + 24 * i) != table[i])
            return CX_UNSUPPORTED;
    }
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        for (unsigned k = 0; k < CX_LEVELS; k++) {
            levels->mv[i][k][0] = word(table[i] + 8 * k);
            levels->mv[i][k][1] = word(table[i] + 8 * k + 4);
        }
    }
    return CX_OK;
}
