/* SPDX-License-Identifier: MIT */
#include "handoff.h"

/* The stock OS takes instantaneous voltages for source selection. In
 * particular, after unplugging, the filtered VSYS can still be higher
 * than the pack. The pack's own filter supplies the displayed level. */
static int supply(const struct cx_power* p, const struct cx_aux* aux) {
    const struct cx_monitor* b = &p->battery;
    if (b->low_flag == 2)
        return CX_SUPPLY_PACK;
    if (p->power_flags)
        return CX_SUPPLY_PORT;
    int32_t system = b->filter[CX_VSYS].instant;
    if (b->filter[CX_PACK].instant > system)
        return CX_SUPPLY_PACK;
    if (!aux || aux->first_mv < 0)
        return CX_RETRY;
    if (aux->first_mv > system) {
        if (aux->second_mv < 0)
            return CX_RETRY;
        if (aux->second_mv > 3000)
            return CX_SUPPLY_AUX;
    }
    if (b->filter[CX_SUM].instant > 1000 && b->filter[CX_COMPONENT_A].instant > 500 &&
        b->filter[CX_COMPONENT_B].instant >= system - 99)
        return CX_SUPPLY_COMPONENTS;
    return b->filter[CX_PACK].instant < system - 99 ? CX_SUPPLY_OTHER : CX_SUPPLY_PACK;
}

int cx_power_status(const struct cx_power* p, const struct cx_aux* aux, struct cx_status* out) {
    if (!p || !out || !p->battery.ready)
        return CX_MISSING;
    if (!cx_late_pack(p))
        return CX_UNSUPPORTED;
    const struct cx_filter* pack = &p->battery.filter[CX_PACK];
    if (pack->level >= CX_LEVELS || pack->filtered < 0 || pack->instant < 0 ||
        p->battery.filter[CX_VSYS].instant < 0)
        return CX_MISSING;
    int value = supply(p, aux);
    if (value < 0)
        return value;
    *out = (struct cx_status){(enum cx_supply)value, pack->filtered, pack->level,
                              cx_uses_held_pack(p)};
    return CX_OK;
}

int cx_charge_check(struct cx_power* p, int32_t adc0, int32_t adc5, int32_t adc6,
                    int extra_source_active, struct cx_charge_check* out) {
    if (!p || !out || !p->battery.ready || adc5 < 0)
        return CX_MISSING;
    if (!cx_late_pack(p))
        return CX_UNSUPPORTED;
    /* Charging uses held_mv. Refresh it from the pack filter before
     * that state, or from an actual conversion in the timed pause. */
    int32_t held = p->battery.held_mv;
    if (!cx_uses_held_pack(p))
        held = p->battery.filter[CX_PACK].filtered;
    else if (p->mode == 6)
        held = adc0;
    if (adc5 > 4500 && extra_source_active < 0)
        return CX_MISSING;
    int select = adc5 > 4500 && !extra_source_active;
    if (held < 0 || (!select && adc6 < 0))
        return CX_MISSING;
    p->battery.held_mv = held;
    out->select_input = (uint32_t)select;
    out->event = select || adc6 > 3000 ? 7u : 6u;
    return CX_OK;
}

int cx_light(struct cx_panel* panel, enum cx_light_action action, uint32_t* duty) {
    if (!panel || !duty)
        return CX_MISSING;
    if (panel->kind >= sizeof panel->parameters / sizeof panel->parameters[0])
        return CX_UNSUPPORTED;
    const uint16_t* v = panel->parameters[panel->kind];
    int32_t step = (int16_t)v[3];
    uint32_t lo = v[0] < v[1] ? v[0] : v[1], hi = v[0] > v[1] ? v[0] : v[1];
    if (!step || panel->midpoint != v[2] || panel->step != v[3] || panel->midpoint < lo ||
        panel->midpoint > hi || panel->duty < lo || panel->duty > hi)
        return CX_MISSING;
    switch (action) {
    case CX_LIGHT_DOWN:
    case CX_LIGHT_UP: {
        int32_t d = (int32_t)panel->duty + (action == CX_LIGHT_UP ? step : -step);
        if (d >= (int32_t)lo && d <= (int32_t)hi)
            panel->duty = (uint32_t)d;
        break;
    }
    case CX_LIGHT_DIM:
        *duty = v[0];
        return CX_OK;
    case CX_LIGHT_RESTORE:
        break;
    default:
        return CX_UNSUPPORTED;
    }
    *duty = panel->duty;
    return CX_OK;
}
