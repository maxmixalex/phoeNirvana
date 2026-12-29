/* SPDX-License-Identifier: MIT
 * Reads cached measurements from the running first-generation CX OS.
 * No direct conversion requests, task calls, SPI transactions or controller writes.
 */
#include "cx_power.h"

static uint32_t word(uint32_t addr) {
    return *(volatile const uint32_t*)(uintptr_t)addr;
}
static uint16_t half(uint32_t addr) {
    return *(volatile const uint16_t*)(uintptr_t)addr;
}
static uint8_t byte(uint32_t addr) {
    return *(volatile const uint8_t*)(uintptr_t)addr;
}

#include "stock_layout.h"

static void read_calibration(struct cx_power* p, uint32_t gains, uint32_t pairs) {
    for (unsigned i = 0; i < CX_ADC_COUNT; i++) {
        p->adc.gain[i] = word(gains + 4 * i);
        p->adc.mv[i][0] = word(pairs + 8 * i);
        p->adc.mv[i][1] = word(pairs + 8 * i + 4);
    }
}

static void read_filters(struct cx_power* p, uint32_t start) {
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        uint32_t f = start + 24 * i;
        p->battery.filter[i].filtered = word(f);
        p->battery.filter[i].instant = word(f + 4);
        p->battery.filter[i].previous = word(f + 8);
        p->battery.filter[i].count = word(f + 12);
        p->battery.filter[i].level = byte(f + 16);
    }
}

static void read_charger_lines(struct cx_power* p) {
    /* Only the charger lines on a late board. Do not read the gated USB core. */
    p->gpio5_dir = p->gpio5_out = p->gpio5_in = 0;
    if (p->features & 0x80) {
        p->gpio5_dir = byte(0x90000150) & 0x38;
        p->gpio5_out = byte(0x90000154) & 0x38;
        p->gpio5_in = byte(0x90000158) & 0x38;
    }
}

static void read_panel(struct cx_panel* p, uint32_t parameters, uint32_t midpoint, uint32_t kind,
                       unsigned profiles) {
    p->kind = kind;
    for (unsigned i = 0; i < 2; ++i)
        for (unsigned j = 0; j < 4; ++j)
            p->parameters[i][j] = i < profiles ? half(parameters + 8 * i + 2 * j) : 0;
    p->midpoint = word(midpoint);
    p->step = half(midpoint + 4);
    p->duty = word(0x900f0020);
}

static int selected_backlight(struct cx_panel* panel, uint32_t offset) {
    const uint16_t* v = panel->parameters[panel->kind];
    int32_t step = (int16_t)v[3];
    uint32_t lo = v[0] < v[1] ? v[0] : v[1], hi = v[0] > v[1] ? v[0] : v[1];
    panel->duty = panel->midpoint + word(offset);
    if (lo <= 0x100 || hi > 0x1ff || lo == hi || panel->duty < lo || panel->duty > hi ||
        v[2] != panel->midpoint || v[2] < lo || v[2] > hi || v[3] != panel->step || !step ||
        (step > 0) != (v[1] > v[0]))
        return -1;
    return 0;
}

#include "stock_early.inc"

static unsigned battery(const struct layout* l, struct cx_power* p) {
    uint32_t base = l->monitor;
    if (word(l->features + 0x24) != 0x4c9e5f91 || word(base + 0x40) != 0x53454d41 ||
        word(base + 0xe0) != 0x45564e54 || word(base + 0x1f0) != 0x53454d41 ||
        word(l->gain_offset == 12 ? l->calibration + 56 : l->calibration - 4) != 1)
        return 0;
    p->features = word(l->features + 8);
    p->adc.nominal = word(l->scale + 4);
    p->adc.reference = word(l->scale + (l->gain_offset == 12 ? 8 : 36));
    read_calibration(p, l->scale + l->gain_offset, l->calibration);
    p->battery.low_count = word(base);
    p->battery.low_flag = byte(base + 4);
    p->battery.ready = (word(base + 0xec) >> 16) & 1u;
    p->battery.held_mv = word(base + 0x30);
    read_filters(p, base + 0x5c);
    p->mode = byte(base + 0x20c);
    p->source = byte(l->scale + 0x1f8);
    p->power_flags = word(base + 0x2dc);
    read_charger_lines(p);
    return CX_STOCK_POWER;
}

static unsigned display(const struct layout* l, struct cx_panel* p) {
    uint32_t base = l->panel;
    if (word(l->panel_ref) != base || word(base + 0x68) != base + 12 ||
        word(base + 12) != 0x00f00140 || byte(base + 0x6c) != 1)
        return 0;
    read_panel(p, base + 20, base + 0x80, byte(base + 0xe0), 2);
    return CX_STOCK_PANEL;
}
unsigned cx_read_stock(uint32_t signature, struct cx_power* power, struct cx_panel* panel) {
    if (word(0x10000020) != signature)
        return 0;
    const struct layout* l = stock_layout(signature);
    if (!l)
        return early_stock(signature, power, panel);
    unsigned flags = power ? battery(l, power) : 0;
    if (panel)
        flags |= display(l, panel);
    return flags;
}

/* The instantaneous PWM duty may be temporarily dimmed or off. Copy the
 * selected level from the stock screen owner, relative to its midpoint. */
int cx_capture_backlight(struct cx_panel* panel) {
    uint32_t signature = word(0x10000020);
    const struct layout* l = stock_layout(signature);
    if (!panel)
        return -1;
    if (!l)
        return early_backlight(signature, panel);
    if (!display(l, panel) || panel->kind >= 2)
        return -1;
    return selected_backlight(panel, l->panel + 0x70);
}
