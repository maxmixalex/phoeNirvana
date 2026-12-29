/* SPDX-License-Identifier: MIT */
#ifndef CX_STOCK_LAYOUT_H
#define CX_STOCK_LAYOUT_H

struct layout {
    uint32_t signature;
    uint32_t features, scale, calibration, monitor;
    uint32_t panel, panel_ref, gain_offset;
};
static const struct layout layouts[] = {
#include "stock_layout.inc"
};

static const struct layout* stock_layout(uint32_t signature) {
    for (unsigned i = 0; i < sizeof layouts / sizeof layouts[0]; ++i)
        if (layouts[i].signature == signature)
            return &layouts[i];
    return 0;
}

#include "cx_guest_adc.h"

struct cx_early_layout {
    uint32_t signature, features, scale, calibration, monitor, panel, panel_ref;
    enum cx_adc_policy policy;
};

static const struct cx_early_layout early_layouts[] = {
#include "stock_early_layout.inc"
};

static const struct cx_early_layout* early_layout(uint32_t signature) {
    for (unsigned i = 0; i < sizeof early_layouts / sizeof early_layouts[0]; ++i)
        if (early_layouts[i].signature == signature)
            return &early_layouts[i];
    return 0;
}
#endif
