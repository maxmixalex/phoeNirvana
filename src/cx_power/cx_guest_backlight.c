/* SPDX-License-Identifier: MIT
 * Class 27, 6.4.0.74 non-CAS. The guest counts down from full brightness.
 * The first-generation PWM uses signed steps in the panel's own direction.
 */
#include "cx_light_sync.h"
#include "cx_wait_ticks.h"
#include "handoff.h"

#define PWM (*(volatile uint32_t*)(uintptr_t)0x900f0020u)

__attribute__((section(".cx.panel"))) static struct cx_panel panel;
_Static_assert(sizeof panel == 32, "panel handoff");

/* Dimming is transient. A second idle notification must never restart the
 * fade from the saved user level, which could flash the backlight. */
static uint32_t dimmed;
/* Publish only a completed class-27 Off transition to the idle hook.
 * A dimmed panel is still on. No MMIO probing in the scheduler loop. */
__attribute__((section(".cx.idle"))) volatile uint32_t cx_lights_out;

static int relight(void) {
    /* An earlier class-27 resume left the lamp dark. Only apply the
     * calibration once both ENABLE and PWR have reached the controller. */
    if ((*(volatile uint32_t*)(uintptr_t)0xc0000018u & 0x801u) != 0x801u)
        return 0;
    PN_CX_LIGHT_CALLBACK = 0;
    /* The CM and first-generation CX power-on sequences both hold full
     * duty for four 32 kHz ticks. Never leave full duty on a stopped clock. */
    PWM = 0x1ff;
    int rc = cx_wait_ticks(4);
    PWM = panel.duty;
    dimmed = 0;
    cx_lights_out = 0;
    return rc;
}

static int wake(void) {
    PN_CX_LIGHT_CALLBACK = relight;
    return relight();
}

static int dim(uint32_t target) {
    /* Match the guest's six PWM counts every 10 ms. The physical endpoint
     * and direction belong to the captured panel. Leave interrupts enabled
     * and finish at the dim setting even if the timer has stopped. */
    if (dimmed)
        return 0;
    int32_t distance = (int32_t)target - (int32_t)panel.duty;
    int32_t step = distance < 0 ? -6 : 6;
    int rc = 0;
    for (int32_t v = (int32_t)panel.duty; v != (int32_t)target;) {
        if ((rc = cx_wait_ticks(327)))
            break;
        v += step;
        if ((step > 0 && v >= (int32_t)target) || (step < 0 && v <= (int32_t)target))
            break;
        PWM = (uint32_t)v;
    }
    PWM = target;
    dimmed = 1;
    return rc;
}

__attribute__((section(".cx.control"))) void cx_backlight_control(uint32_t* owner, int32_t* req) {
    if (!req)
        return;
    req[2] = -19;
    if (!owner || !owner[7])
        return;
    uint32_t* driver = (uint32_t*)(uintptr_t)owner[7];
    uint32_t* state = (uint32_t*)(uintptr_t)driver[19];
    if (!state || panel.kind >= 2)
        return;

    const uint16_t* v = panel.parameters[panel.kind];
    int32_t direction = v[1] > v[0] ? 1 : -1;
    int32_t span = ((int32_t)v[1] - v[0]) * direction;
    uint32_t duty;
    req[2] = 0;
    switch (req[0]) {
    case 1:
    case 101:
        /* A full PM suspend (100) may be followed by resume (101) without
         * an explicit panel-on command (1002). Restore the physical output
         * before declaring the driver active. Initial attach inherits PWM. */
        if (req[0] == 101 && state[0])
            req[2] = wake();
        if (req[0] == 1) {
            PN_CX_LIGHT_CALLBACK = 0;
            cx_lights_out = 0;
        }
        state[0] = 0;
        state[2] = (uint32_t)span;
        state[3] = 0;
        state[5] = (uint32_t)((int16_t)v[3] * direction);
        break;
    case 7:
    case 100:
    case 1001:
        PN_CX_LIGHT_CALLBACK = 0;
        if (!cx_lights_out)
            PWM = 0x100;
        state[0] = 1;
        cx_lights_out = 1;
        break;
    case 1002:
        if (state[0] || PN_CX_LIGHT_CALLBACK)
            req[2] = wake();
        else if (dimmed || PWM != panel.duty) {
            PWM = panel.duty;
            dimmed = 0;
        }
        state[0] = 0;
        break;
    case 1003:
    case 1005:
        if (state[0] || (req[0] == 1005 && (req[3] < 0 || req[3] > span))) {
            req[2] = -110;
            return;
        }
        panel.duty = req[0] == 1003 ? panel.midpoint : (uint32_t)(v[1] - direction * req[3]);
        if (!PN_CX_LIGHT_CALLBACK)
            PWM = panel.duty;
        dimmed = 0;
        break;
    case 1006:
    case 1007:
    case 1008:
        if (!state[0]) {
            enum cx_light_action action = req[0] == 1006   ? CX_LIGHT_UP
                                          : req[0] == 1007 ? CX_LIGHT_DOWN
                                                           : CX_LIGHT_DIM;
            if (cx_light(&panel, action, &duty)) {
                req[2] = -110;
                return;
            }
            if (PN_CX_LIGHT_CALLBACK)
                break;
            if (action == CX_LIGHT_DIM)
                req[2] = dim(duty);
            else {
                PWM = duty;
                dimmed = 0;
            }
        }
        break;
    case 1004:
        break;
    default:
        req[2] = -6;
        return;
    }
    state[4] = (uint32_t)(((int32_t)v[1] - (int32_t)panel.duty) * direction);
    if (req[0] == 1004 || (req[0] >= 1006 && req[0] <= 1008))
        req[3] = (int32_t)state[4];
}
