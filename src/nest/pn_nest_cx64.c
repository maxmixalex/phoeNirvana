/* SPDX-License-Identifier: MIT */
#include "pn_nest.h"
#include "pn_nest_native_cm24.h"

extern void cx_adc_control(void*, uint32_t*);

/* The caller holds the namespace without task preemption. This is the
 * synchronous CX conversion service, with its own per-conversion IRQ mask.
 * A missing reading must never let an optional transfer start. */
int pnnest_cm24_power_poll(void) {
    uint32_t packet[4] = {1002, 0, ~0u, 1};
    cx_adc_control(0, packet);
    return !packet[2] && packet[3] >= 3650 && packet[3] <= 5000 ? PNNEST_OK : PNNEST_LOW_BATTERY;
}
