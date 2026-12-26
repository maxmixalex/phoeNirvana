/* SPDX-License-Identifier: MIT */
#ifndef CX_GUEST_ADC_H
#define CX_GUEST_ADC_H
#include "cx_power.h"

struct cx_adc_input {
    uint32_t features;
    struct cx_calibration calibration;
};
_Static_assert(sizeof(struct cx_adc_input) == 96, "ADC handoff");
int cx_capture_adc(struct cx_adc_input* out);
#endif
