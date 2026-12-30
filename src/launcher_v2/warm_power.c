/* SPDX-License-Identifier: MIT
 * Carry calibrated device data only. No pending USB detection, charging
 * permission, task pointer or DMA descriptor survives a switch. */
#include "warm_power.h"
#include "cm31_service.h"
#include "cm31_service_handoff.h"
#include "pn_compressed.h"
#include "pn_cx_flat.h"
#include "warm_power_bindings.h"
#include <stddef.h>

#define WORD(a) (*(const volatile uint32_t*)(uintptr_t)(a))
#define BYTE(a) (*(const volatile uint8_t*)(uintptr_t)(a))

_Static_assert(PW_CX_INPUT == CX_RAM + CX_ADC && PW_CX_PANEL == CX_RAM + CX_PANEL,
               "decoder must receive the live host services' bindings");

static int safe_pack(int32_t mv) {
    return mv >= 3650 && mv <= 5000;
}

static int32_t sample_pack(uintptr_t control) {
    uint32_t packet[] = {1002, 0, ~0u, 1};
    ((void (*)(void*, uint32_t*))control)(0, packet);
    return packet[2] ? -1 : (int32_t)packet[3];
}

static int cx_sample(struct cx_bindings* destination) {
    /* Same calibrated pack conversion used by Nest. This runs once before
     * selection and again after storage closes, with no scheduler dependency. */
    const struct cx_adc_input* in = (const void*)PW_CX_INPUT;
    const struct cx_panel* panel = (const void*)PW_CX_PANEL;
    if (!cx_adc_features(in->features) || in->policy > CX_ADC_PERCENT || !in->calibration.nominal ||
        !in->calibration.reference || panel->kind >= 2)
        return 0;
    if (!safe_pack(sample_pack(PW_CX_CONTROL)))
        return 0;
    if (destination) {
        destination->adc = *in;
        destination->panel = *panel;
    }
    return 1;
}

static int cm_sample(struct pncm31_service_handoff* out) {
    const struct pncm31_service_status* status = (const void*)PW_CM_STATUS;
    const struct pncm31_service_handoff* history = (const void*)PW_CM_HISTORY;
    const struct pncm_battery_state* battery = (const void*)PW_CM_BATTERY;
    const struct pncm31_charge_state* charge = (const void*)PW_CM_CHARGE;
    int (*valid)(const struct pncm31_service_handoff*) = (void*)PW_CM_VALID;
    /* This is the last published stable BattMon pair. Never read a pending
     * conversion or attempt to acquire a guest semaphore after teardown. */
    const struct pncm_battery_filter* pack = &battery->filter[4];
    if (status->magic != PNCM31_SERVICE_MAGIC || !status->initialized || !status->task_ready ||
        !status->cycles || status->fault || WORD(PW_CM_FAULT) || WORD(PW_CM_CLOCK + 4) ||
        !charge->present || (BYTE(0x90000150u) & 28u) != 4u || (BYTE(0x90000158u) & 4u) ||
        battery->low_counter || battery->low_flag || pack->level >= 4 || pack->count != 8 ||
        !safe_pack(pack->instant_mv) || !safe_pack(pack->filtered_mv) ||
        pack->filtered_mv != pack->previous_mv || !valid(history))
        return 0;
    /* The return namespace keeps preemption disabled even after detach.
     * Do not leave a charge grant active while waiting in Boot Manager.
     * Native restart subsequently calls stop and confirms both outputs. */
    if (out) {
        if (!status->stopped || !status->paused)
            return 0;
    } else if (status->stopped || ((int (*)(void))PNCM31_SERVICE_PAUSE)()) {
        return 0;
    }
    if ((BYTE(0x90000154u) & 0x48u) || WORD(PNCM31_ADC_STATE) != 1)
        return 0;
    int32_t mv = sample_pack(PNCM31_ADC_CONTROL);
    if (!safe_pack(mv) || (BYTE(0x90000158u) & 4u))
        return 0;
    if (!out)
        return 1;
    *out = *history;
    out->battery = *battery;
    out->charge = *charge;
    /* Refresh the outgoing sample with the original owner's filter and
     * thresholds. Keep its over-time protection and low hysteresis. */
    const struct pncm_battery_config* config = (const void*)PW_CM_CONFIG;
    struct pncm_battery_filter* next = &out->battery.filter[4];
    int (*step)(struct pncm_battery_filter*, const int32_t[7][2]) = (void*)PW_CM_FILTER;
    next->instant_mv = mv;
    if (step(next, config->level[4]) || next->level >= 4 || !safe_pack(next->filtered_mv))
        return 0;
    out->charge.cached_voltage = next->filtered_mv;
    out->charge.report_enabled = 0;
    /* Civil-clock corrections apply to this service lifetime. Convert
     * its timestamps back to RTC seconds for the next fresh owner. */
    uint32_t offset = WORD(PW_CM_CLOCK);
    out->charge.source_seconds += offset;
    out->charge.mode_seconds += offset;
    out->charge.detected = out->charge.detect_ms = 0;
    out->charge.source_state = out->charge.event_hold = 0;
    for (unsigned i = 0; i < 3; ++i) {
        out->gpio[i] = BYTE(0x90000050u + 4 * i);
        out->gpio[i + 3] = BYTE(0x90000150u + 4 * i);
    }
    out->crc = pncp_crc32(out, offsetof(struct pncm31_service_handoff, crc));
    out->commit = out->crc ^ PNCM31_HANDOFF_MAGIC;
    return valid(out);
}

int pw_power_ready(int cx) {
    if (cx)
        return cx_sample(NULL);
    /* The service publishes its pair under a task semaphore. Prevent a
     * context switch during this bounded read; leave interrupts as found. */
    uint32_t saved, masked;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(saved), "=&r"(masked)
                     :
                     : "memory", "cc");
    int ready = cm_sample(NULL);
    __asm__ volatile("msr cpsr_c,%0" : : "r"(saved) : "memory", "cc");
    return ready;
}

int pw_power_commit(int cx, void* context, struct cx_bindings* bindings) {
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    if ((cpsr & 0xc0u) != 0xc0u)
        return 0;
    if (cx)
        return bindings && cx_sample(bindings);
    return context && cm_sample((void*)((uint8_t*)context + PNCM31_HANDOFF_OFFSET));
}
