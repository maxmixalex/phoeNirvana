/* SPDX-License-Identifier: MIT
 * Run in the stock address space before guest startup. Only the calibrated
 * transfer function is inherited. No stale voltage or charger flags.
 */
#include "cx_guest_adc.h"
#include "monitor.h"

int cx_capture_adc(struct cx_adc_input* out, struct cx_power* p) {
    uint32_t signature = *(volatile const uint32_t*)(uintptr_t)0x10000020;
    /* Let the caller use this same snapshot to check low battery. Only
     * the newer charge service owns the mode byte on the later boards. */
    if (!out || !p || !(cx_read_stock(signature, p, 0) & CX_STOCK_POWER) ||
        !cx_adc_features(p->features) || ((p->features & 0x80u) && p->mode > 7) ||
        !p->adc.nominal || !p->adc.reference)
        return CX_MISSING;
    for (unsigned i = 0; i < CX_ADC_COUNT; i++) {
        if (!p->adc.gain[i] || p->adc.mv[i][0] < 0 || p->adc.mv[i][1] <= p->adc.mv[i][0])
            return CX_MISSING;
    }
    out->features = (uint16_t)p->features;
    out->policy = (uint16_t)cx_stock_adc_policy(signature);
    out->calibration.nominal = p->adc.nominal;
    out->calibration.reference = p->adc.reference;
    for (unsigned i = 0; i < CX_ADC_COUNT; i++) {
        out->calibration.gain[i] = p->adc.gain[i];
        out->calibration.mv[i][0] = p->adc.mv[i][0];
        out->calibration.mv[i][1] = p->adc.mv[i][1];
    }
    return CX_OK;
}
