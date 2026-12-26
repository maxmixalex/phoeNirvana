/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX_MONITOR_H
#define PHOE_CX_MONITOR_H
#include "cx_power.h"

/* Values and effect requests only. No GPIO, ADC, timer or IRQ ownership. */
enum cx_result { CX_OK = 0, CX_MISSING = -1, CX_RETRY = -2, CX_UNSUPPORTED = -3 };
enum cx_event { CX_NO_EVENT = 0, CX_POWER_EVENT_2 = 2, CX_POWER_EVENT_8 = 8 };
struct cx_levels {
    int32_t mv[CX_FILTERS][CX_LEVELS][2];
};
struct cx_sample {
    int32_t a, b, system, pack;
};
struct cx_raw {
    int32_t adc0, adc1, adc2, adc4;
};
struct cx_aux {
    int32_t first_mv, second_mv;
};
struct cx_effect {
    enum cx_event power_event;
    uint32_t notify;
};

/* Rechargeable pack, converted ADC readings and the late-board path. */
static inline int cx_late_pack(const struct cx_power* p) {
    return (p->features & 0x85u) == 0x85u && p->mode <= 7;
}
static inline unsigned cx_uses_held_pack(const struct cx_power* p) {
    return p->mode >= 2 && p->mode <= 6;
}

/* Only use on the stock OS, before the original memory is repurposed. */
int cx_read_levels(uint32_t signature, struct cx_levels* levels);

/* One stock ADC result uses ten raw values, dropping one maximum and minimum.
 * ADC3 reference and ADC6 auxiliary measurements are independent of USB state. */
int cx_adc_reduce(const int32_t samples[10], int32_t* raw);
/* A provisional reference is local to one measurement until it succeeds. */
int cx_adc_scaled(const struct cx_calibration* c, unsigned channel, int32_t raw, uint32_t reference,
                  int32_t* mv);
int cx_adc_voltage(const struct cx_calibration* c, unsigned channel, int32_t raw, int32_t* mv);
int cx_reference(const struct cx_calibration* c, int32_t first_sys_raw, int32_t ref_raw,
                 int32_t second_sys_raw, uint32_t* reference);
int cx_sample_mv(const struct cx_power* p, const struct cx_raw* r, struct cx_sample* sample);
int cx_update(struct cx_power* p, const struct cx_levels* levels, const struct cx_sample* first,
              const struct cx_sample* second, const struct cx_aux* aux, struct cx_effect* effect);
#endif
