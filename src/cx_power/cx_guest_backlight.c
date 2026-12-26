/* SPDX-License-Identifier: MIT
 * Class 27, 6.4.0.74 non-CAS. The guest counts down from full brightness.
 * The first-generation PWM uses signed steps in the panel's own direction.
 */
#include "handoff.h"

#define PWM (*(volatile uint32_t*)(uintptr_t)0x900f0020u)
#define TICK (*(volatile uint32_t*)(uintptr_t)0x900d0024u)

__attribute__((section(".cx.panel"))) static struct cx_panel panel;
_Static_assert(sizeof panel == 32, "panel handoff");

static int wake(void) {
    /* Stock CX briefly drives full duty on enable, for four 32k ticks.
     * Always restore the requested level even if the clock is stopped. */
    PWM = 0x1ff;
    uint32_t start = TICK;
    for (unsigned i = 0; i < 32768; ++i)
        if ((uint16_t)(start - TICK) >= 4u) {
            PWM = panel.duty;
            return 0;
        }
    PWM = panel.duty;
    return -50;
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
        state[0] = 0;
        state[2] = (uint32_t)span;
        state[3] = 0;
        state[5] = (uint32_t)((int16_t)v[3] * direction);
        break;
    case 7:
    case 100:
    case 1001:
        PWM = 0x100;
        state[0] = 1;
        break;
    case 1002:
        if (state[0])
            req[2] = wake();
        else
            PWM = panel.duty;
        state[0] = 0;
        break;
    case 1003:
    case 1005:
        if (state[0] || (req[0] == 1005 && (req[3] < 0 || req[3] > span))) {
            req[2] = -110;
            return;
        }
        panel.duty = req[0] == 1003 ? panel.midpoint : (uint32_t)(v[1] - direction * req[3]);
        PWM = panel.duty;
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
            PWM = duty;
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
