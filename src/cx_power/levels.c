/* SPDX-License-Identifier: MIT */
#include "monitor.h"
#include "stock_layout.h"
static uint32_t word(uint32_t addr) {
    return *(volatile const uint32_t*)(uintptr_t)addr;
}
int cx_read_levels(uint32_t signature, struct cx_levels* levels) {
    if (!levels || word(0x10000020) != signature)
        return CX_UNSUPPORTED;
    /* Filter 2 and filter 3 share the same table on this OS. */
    const struct layout* l = stock_layout(signature);
    uint32_t filters, base;
    if (l) {
        filters = l->monitor + 0x70;
        base = l->scale + 0x118;
    } else {
        const struct cx_early_layout* early = early_layout(signature);
        if (!early)
            return CX_UNSUPPORTED;
        int direct = early->policy == CX_ADC_DIRECT;
        filters = early->monitor + (direct ? 0x14 : 0x70);
        base = early->scale + (direct ? 0x110 : 0x114);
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
