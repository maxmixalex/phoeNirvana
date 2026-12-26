/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX_HANDOFF_H
#define PHOE_CX_HANDOFF_H
#include "monitor.h"

/* BattMon's active supply is separate from the USB charger's source and
 * mode. The pack level in this report is the native band, not a percentage. */
enum cx_supply {
    CX_SUPPLY_COMPONENTS = 0,
    CX_SUPPLY_PACK,
    CX_SUPPLY_PORT,
    CX_SUPPLY_AUX,
    CX_SUPPLY_OTHER
};
struct cx_status {
    enum cx_supply supply;
    int32_t pack_mv;
    uint32_t band, held;
};

/* Pass two auxiliary readings only when the native decision needs them.
 * CX_RETRY requests a missing ADC6 measurement, never a guess from GPIO. */
int cx_power_status(const struct cx_power* power, const struct cx_aux* aux, struct cx_status* out);

/* Run at a charger evaluation, outside the periodic battery filter.
 * fresh_adc0_mv is used only in the calibrated remeasurement state.
 * extra_source_active is consulted only above 4500 mV on ADC5.
 * Pass negative values for missing measurements or unavailable inputs. */
struct cx_charge_check {
    uint32_t event, select_input;
};
int cx_charge_check(struct cx_power* power, int32_t fresh_adc0_mv, int32_t adc5_mv, int32_t adc6_mv,
                    int extra_source_active, struct cx_charge_check* out);

/* One logical operation. The owner applies the requested duty to its mapped
 * PWM register. Dimming never overwrites the user's selected duty. */
enum cx_light_action { CX_LIGHT_DOWN, CX_LIGHT_UP, CX_LIGHT_DIM, CX_LIGHT_RESTORE };
int cx_light(struct cx_panel* panel, enum cx_light_action action, uint32_t* duty);

#endif
