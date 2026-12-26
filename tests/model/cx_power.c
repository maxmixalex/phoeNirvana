/* SPDX-License-Identifier: MIT */
#include "handoff.h"
#include "charge_events.h"
#include <assert.h>
#include <stddef.h>

/* A recently unplugged system rail can have a higher filtered voltage
 * than the pack even after its instantaneous value has fallen below it. */
static void power(void) {
    struct cx_power p = {.features = 0x85, .source = 1, .mode = 1};
    struct cx_status s;
    p.battery.ready = 1;
    p.battery.filter[CX_VSYS] = (struct cx_filter){4300, 4120, 4300, 8, 0};
    p.battery.filter[CX_PACK] = (struct cx_filter){4140, 4130, 4140, 8, 0};
    assert(cx_power_status(&p, NULL, &s) == CX_OK);
    assert(s.supply == CX_SUPPLY_PACK && s.pack_mv == 4140 && !s.held && !s.band);
    struct cx_charge_check action;
    assert(cx_charge_check(&p, -1, 4500, 3000, 0, &action) == CX_OK);
    assert(!action.select_input && action.event == 6 && p.battery.held_mv == 4140);
    struct cx_charge_actions a;
    uint8_t usb[8] = {0, 0, 0, 0, 1};
    assert(cx_charge_translate(0x710009, usb, sizeof usb, 0, 0, &a) == 0);
    assert(a.source == 2 && a.event == 8);
    p.source = a.source;
    /* Delivered separately by the power owner, not inferred from the
     * previous event, GPIO readback, or a USB-shaped voltage. */
    p.mode = 2;
    p.power_flags = 1;
    p.battery.filter[CX_VSYS].instant = 4700;
    assert(cx_power_status(&p, NULL, &s) == CX_OK);
    assert(s.supply == CX_SUPPLY_PORT && s.held && s.pack_mv == 4140);
    assert(cx_charge_check(&p, 3900, 4501, -1, 0, &action) == CX_OK);
    assert(action.select_input && action.event == 7 && p.battery.held_mv == 4140);
    p.mode = 6;
    assert(cx_charge_check(&p, 3900, 4501, 3001, -1, &action) == CX_MISSING);
    assert(cx_charge_check(&p, 3900, 4501, -1, 1, &action) == CX_MISSING);
    assert(action.select_input && action.event == 7 && p.battery.held_mv == 4140);
    assert(cx_charge_check(&p, 3900, 4501, 3000, 1, &action) == CX_OK);
    assert(!action.select_input && action.event == 6 && p.battery.held_mv == 3900);
    p.battery.low_flag = 2;
    assert(cx_power_status(&p, NULL, &s) == CX_OK && s.supply == CX_SUPPLY_PACK);
    p.battery.low_flag = p.power_flags = 0;
    assert(cx_power_status(&p, NULL, &s) == CX_RETRY);
    struct cx_aux aux = {5000, 3001};
    assert(cx_power_status(&p, &aux, &s) == CX_OK && s.supply == CX_SUPPLY_AUX);
    aux.second_mv = 3000;
    assert(cx_power_status(&p, &aux, &s) == CX_OK && s.supply == CX_SUPPLY_OTHER);
    p.battery.filter[CX_SUM].instant = 5200;
    p.battery.filter[CX_COMPONENT_A].instant = 600;
    p.battery.filter[CX_COMPONENT_B].instant = 4601;
    assert(cx_power_status(&p, &aux, &s) == CX_OK && s.supply == CX_SUPPLY_COMPONENTS);
}

static void brightness(void) {
    struct cx_panel panel = {1, 386, 386, 25, {{282, 462, 362, 20}, {286, 511, 386, 25}}};
    uint32_t duty;
    for (unsigned n = 0; n < 6; ++n)
        assert(cx_light(&panel, CX_LIGHT_UP, &duty) == CX_OK);
    assert(duty == 511);
    assert(cx_light(&panel, CX_LIGHT_DIM, &duty) == CX_OK && duty == 286);
    assert(cx_light(&panel, CX_LIGHT_RESTORE, &duty) == CX_OK && duty == 511);
    assert(cx_light(&panel, CX_LIGHT_DOWN, &duty) == CX_OK && duty == 486);
    panel.kind = 0;
    assert(cx_light(&panel, CX_LIGHT_DOWN, &duty) == CX_MISSING && duty == 486);
    panel.midpoint = panel.duty = 362;
    panel.step = 20;
    assert(cx_light(&panel, CX_LIGHT_DOWN, &duty) == CX_OK && duty == 342);
    assert(cx_light(&panel, CX_LIGHT_DIM, &duty) == CX_OK && duty == 282);
    assert(cx_light(&panel, CX_LIGHT_RESTORE, &duty) == CX_OK && duty == 342);
    panel.kind = 2;
    assert(cx_light(&panel, CX_LIGHT_DOWN, &duty) == CX_UNSUPPORTED && duty == 342);
}

int main(void) {
    power();
    brightness();
    return 0;
}
