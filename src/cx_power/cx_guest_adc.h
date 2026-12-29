/* SPDX-License-Identifier: MIT */
#ifndef CX_GUEST_ADC_H
#define CX_GUEST_ADC_H
#include "cx_power.h"

/* The high halfword was zero on all previous 4.x handoffs. Validate
 * the complete feature word before narrowing it. */
enum cx_adc_policy { CX_ADC_LOW_REFERENCE = 0, CX_ADC_DIRECT, CX_ADC_PERCENT };
enum cx_adc_policy cx_stock_adc_policy(uint32_t signature);
struct cx_adc_input {
    uint16_t features, policy;
    struct cx_calibration calibration;
};
_Static_assert(sizeof(struct cx_adc_input) == 96, "ADC handoff");
/* All three first-generation CX families have the calibrated ADC. The
 * 0x80 capability selects the later charge monitor, which is not needed
 * by this one-shot service. Leave its GPIO and policy to their owner. */
static inline int cx_adc_features(uint32_t features) {
    return features == 0x005u || features == 0x085u || features == 0x185u;
}
int cx_capture_adc(struct cx_adc_input* out, struct cx_power* power);
#endif
