/* SPDX-License-Identifier: MIT */
#include "monitor.h"
static uint32_t word(uint32_t addr) {
    return *(volatile const uint32_t*)(uintptr_t)addr;
}
int cx_read_levels(uint32_t signature, struct cx_levels* levels) {
    if (!levels || word(0x10000020) != signature)
        return CX_UNSUPPORTED;
    /* Filter 2 and filter 3 share the same table on this OS. */
    uint32_t filters, base;
    if (signature == 0x103b1860) {
        filters = 0x11369d60;
        base = 0x1128edfc;
    } else if (signature == 0x103b1e60) {
        filters = 0x113d1d60;
        base = 0x112f3e74;
    } else {
        return CX_UNSUPPORTED;
    }
    const uint32_t table[CX_FILTERS] = {base, base + 56, base + 112, base + 112, base + 168};
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        if (word(filters + 24 * i) != table[i])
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
