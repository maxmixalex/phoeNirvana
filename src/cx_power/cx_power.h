/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX_POWER_H
#define PHOE_CX_POWER_H

#include <stdint.h>

/* The original charger, BattMon and appearance state all belong to the
 * running OS. None of the structures below contain addresses or task handles. */
enum { CX_VSYS, CX_SUM, CX_COMPONENT_A, CX_COMPONENT_B, CX_PACK, CX_FILTERS };
enum { CX_ADC_COUNT = 7, CX_LEVELS = 7 };
struct cx_calibration {
    uint32_t nominal, reference;
    uint32_t gain[CX_ADC_COUNT];
    int32_t mv[CX_ADC_COUNT][2];
};
struct cx_filter {
    int32_t filtered, instant, previous;
    uint32_t count, level;
};
struct cx_monitor {
    struct cx_filter filter[CX_FILTERS];
    int32_t held_mv;
    uint32_t low_count, low_flag, ready;
};
struct cx_power {
    struct cx_calibration adc;
    struct cx_monitor battery;
    uint32_t features, mode, source, power_flags;
    uint32_t gpio5_dir, gpio5_out, gpio5_in;
};
struct cx_panel {
    uint32_t kind, duty, midpoint, step;
    uint16_t parameters[2][4];
};
enum { CX_STOCK_POWER = 1, CX_STOCK_PANEL = 2 };

/* Stock OS only. Return the set of fields actually read. */
unsigned cx_read_stock(uint32_t signature, struct cx_power* power, struct cx_panel* panel);
int cx_capture_backlight(struct cx_panel* panel);
#endif
