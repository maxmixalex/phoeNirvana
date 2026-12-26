/* SPDX-License-Identifier: MIT
 * Late first-generation CX ADC calibration, BattMon filtering and low-power
 * event requests. Corresponds to the feature 0x80 path, independent of OS ABI.
 */
#include "monitor.h"

/* A signed sum with weights 8 and 1 must fit. These bounds do not truncate
 * raw readings to a presumed converter bit width. */
static int valid(int32_t mv) {
    return mv >= 0 && mv <= INT32_MAX / 9;
}
int cx_adc_reduce(const int32_t samples[10], int32_t* raw) {
    if (!samples || !raw)
        return CX_MISSING;
    int32_t lo = INT32_MAX, hi = 0, sum = 0;
    for (unsigned i = 0; i < 10; i++) {
        int32_t v = samples[i];
        if (v < 0 || v > INT32_MAX - sum)
            return CX_MISSING;
        if (v < lo)
            lo = v;
        if (v > hi)
            hi = v;
        sum += v;
    }
    *raw = (sum - lo - hi) / 8;
    return CX_OK;
}
int cx_adc_scaled(const struct cx_calibration* c, unsigned channel, int32_t raw, uint32_t reference,
                  int32_t* mv) {
    if (!c || !mv || channel >= CX_ADC_COUNT || raw < 0 || !reference || !c->nominal ||
        !c->gain[channel])
        return CX_MISSING;
    int32_t low = c->mv[channel][0], high = c->mv[channel][1];
    if (low < 0 || high <= low)
        return CX_MISSING;
    /* The stock path truncates before each multiplication. Rounding just
     * once after combining the factors changes results at band boundaries. */
    uint64_t product = (uint64_t)(uint32_t)raw * c->nominal;
    if (product > UINT32_MAX)
        return CX_MISSING;
    uint32_t norm = (uint32_t)product / reference;
    product = (uint64_t)norm * c->gain[channel];
    if (product > UINT32_MAX)
        return CX_MISSING;
    uint32_t scaled = (uint32_t)product / 1000;
    if (scaled > (INT32_MAX - 500u) / 3225)
        return CX_MISSING;
    int32_t nominal = (int32_t)((scaled * 3225 + 500) / 1000);
    int32_t delta = nominal - low;
    if (delta < INT32_MIN / 1000 || delta > (INT32_MAX - 3000) / 1000)
        return CX_MISSING;
    int32_t value = delta * 1000 / (high - low) + 3000;
    if (!valid(value))
        return CX_MISSING;
    *mv = value;
    return CX_OK;
}
int cx_adc_voltage(const struct cx_calibration* c, unsigned channel, int32_t raw, int32_t* mv) {
    return c ? cx_adc_scaled(c, channel, raw, c->reference, mv) : CX_MISSING;
}
int cx_reference(const struct cx_calibration* c, int32_t first_sys_raw, int32_t ref_raw,
                 int32_t second_sys_raw, uint32_t* reference) {
    if (!c || !reference)
        return CX_MISSING;
    uint32_t candidate = c->nominal;
    int32_t sys;
    if (cx_adc_scaled(c, 2, first_sys_raw, candidate, &sys))
        return CX_MISSING;
    if (sys <= 3400) {
        if (ref_raw <= 0)
            return CX_MISSING;
        candidate = (uint32_t)ref_raw;
    }
    if (cx_adc_scaled(c, 2, second_sys_raw, candidate, &sys))
        return CX_MISSING;
    *reference = sys > 3400 ? c->nominal : candidate;
    return CX_OK;
}
int cx_sample_mv(const struct cx_power* p, const struct cx_raw* r, struct cx_sample* out) {
    if (!p || !r || !out)
        return CX_MISSING;
    if (!cx_late_pack(p))
        return CX_UNSUPPORTED;
    int32_t a = 0, b = 0, sys, pack;
    if (cx_adc_voltage(&p->adc, 1, r->adc1, &b) || cx_adc_voltage(&p->adc, 4, r->adc4, &a) ||
        cx_adc_voltage(&p->adc, 2, r->adc2, &sys))
        return CX_MISSING;
    if (cx_uses_held_pack(p)) {
        pack = p->battery.held_mv;
        if (!valid(pack))
            return CX_MISSING;
    } else if (cx_adc_voltage(&p->adc, 0, r->adc0, &pack))
        return CX_MISSING;
    if (b > a)
        b -= a;
    else
        a = b = 0;
    out->a = a;
    out->b = b;
    out->system = sys;
    out->pack = pack;
    return CX_OK;
}
static int filter(struct cx_filter* f, int32_t v, const int32_t table[CX_LEVELS][2]) {
    if (!valid(v) || !valid(f->previous) || f->level >= CX_LEVELS || f->count > INT32_MAX)
        return CX_MISSING;
    f->instant = v;
    if (f->count <= 7) {
        f->previous = v;
        f->count = 8;
    }
    int32_t mv = (v + 8 * f->previous) / 9;
    f->previous = mv;
    f->filtered = mv;
    for (unsigned i = 0; i < CX_LEVELS; i++) {
        unsigned n = f->level;
        if (n && mv > table[n][1])
            --f->level;
        else if (n + 1 < CX_LEVELS && mv < table[n][0])
            ++f->level;
        else
            return CX_OK;
    }
    return CX_MISSING;
}
static int critical(struct cx_monitor* m, const struct cx_aux* aux, struct cx_effect* e) {
    const struct cx_filter* sys = &m->filter[CX_VSYS];
    if (sys->previous <= 3399) {
        if (!aux || !valid(aux->first_mv))
            return CX_MISSING;
        if (aux->first_mv <= 2999 || sys->level > 4) {
            if (!valid(aux->second_mv) || m->low_count >= INT32_MAX)
                return CX_MISSING;
            m->low_flag = 2;
            if (++m->low_count >= 60) {
                if (aux->second_mv <= 3000)
                    e->power_event = CX_POWER_EVENT_8;
                else {
                    e->power_event = CX_POWER_EVENT_2;
                    e->notify = 1;
                }
            }
            return CX_OK;
        }
    }
    m->low_count = 0;
    m->low_flag = 0;
    return CX_OK;
}
static int usable(const struct cx_sample* s) {
    return valid(s->a) && valid(s->b) && valid(s->system) && valid(s->pack);
}
static int differs(int32_t a, int32_t b) {
    return a - b > 49 || b - a > 49;
}
int cx_update(struct cx_power* p, const struct cx_levels* levels, const struct cx_sample* first,
              const struct cx_sample* second, const struct cx_aux* aux, struct cx_effect* effect) {
    if (!p || !levels || !first || !second || !effect || !usable(first) || !usable(second))
        return CX_MISSING;
    if (!cx_late_pack(p))
        return CX_UNSUPPORTED;
    if (differs(first->a, second->a) || differs(first->b, second->b) ||
        differs(first->system, second->system))
        return CX_RETRY;
    int32_t a = (first->a + second->a) / 2, b = (first->b + second->b) / 2;
    int32_t values[CX_FILTERS] = {(first->system + second->system) / 2, a + b, a, b,
                                  (first->pack + second->pack) / 2};
    struct cx_monitor next = p->battery;
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        if (filter(&next.filter[i], values[i], levels->mv[i]))
            return CX_MISSING;
    }
    struct cx_effect e = {CX_NO_EVENT, 0};
    if (critical(&next, aux, &e))
        return CX_MISSING;
    next.ready = 1;
    p->battery = next;
    *effect = e;
    return CX_OK;
}
