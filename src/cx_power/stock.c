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

/* This table and levels.c hold the stock OS addresses. Never follow a pointer read
 * from an object, a task, or an input file. */
struct layout {
    uint32_t signature;
    uint32_t features, scale, calibration, monitor, charge, source, flags;
    uint32_t panel, panel_ref;
};
static const struct layout layouts[] = {
    {0x103b1860, 0x11363aa8, 0x1128ece4, 0x11369b54, 0x11369cf0, 0x11369ed4, 0x1128eedc, 0x11369fcc,
     0x11349890, 0x10024c98},
    {0x103b1e60, 0x113cbaa8, 0x112f3d5c, 0x113d1b54, 0x113d1cf0, 0x113d1ed4, 0x112f3f54, 0x113d1fcc,
     0x113b1890, 0x10024c28}};

static unsigned battery(const struct layout* l, struct cx_power* p) {
    uint32_t base = l->monitor;
    if (word(l->features + 0x24) != 0x4c9e5f91 || word(base + 0x40) != 0x53454d41 ||
        word(base + 0xe0) != 0x45564e54 || word(l->charge + 12) != 0x53454d41 ||
        word(l->calibration + 56) != 1)
        return 0;
    p->features = word(l->features + 8);
    p->adc.nominal = word(l->scale + 4);
    p->adc.reference = word(l->scale + 8);
    for (unsigned i = 0; i < CX_ADC_COUNT; i++) {
        p->adc.gain[i] = word(l->scale + 12 + 4 * i);
        p->adc.mv[i][0] = word(l->calibration + 8 * i);
        p->adc.mv[i][1] = word(l->calibration + 8 * i + 4);
    }
    p->battery.low_count = word(base);
    p->battery.low_flag = byte(base + 4);
    p->battery.ready = (word(base + 0xec) >> 16) & 1u;
    p->battery.held_mv = word(base + 0x30);
    for (unsigned i = 0; i < CX_FILTERS; i++) {
        uint32_t f = base + 0x5c + 24 * i;
        p->battery.filter[i].filtered = word(f);
        p->battery.filter[i].instant = word(f + 4);
        p->battery.filter[i].previous = word(f + 8);
        p->battery.filter[i].count = word(f + 12);
        p->battery.filter[i].level = byte(f + 16);
    }
    p->mode = byte(l->charge + 0x28);
    p->source = byte(l->source);
    p->power_flags = word(l->flags);
    /* Only the charger lines on a late board. Do not read the gated USB core. */
    p->gpio5_dir = p->gpio5_out = p->gpio5_in = 0;
    if (p->features & 0x80) {
        p->gpio5_dir = byte(0x90000150) & 0x38;
        p->gpio5_out = byte(0x90000154) & 0x38;
        p->gpio5_in = byte(0x90000158) & 0x38;
    }
    return CX_STOCK_POWER;
}

static unsigned display(const struct layout* l, struct cx_panel* p) {
    uint32_t base = l->panel;
    if (word(l->panel_ref) != base || word(base + 0x68) != base + 12 ||
        word(base + 12) != 0x00f00140 || byte(base + 0x6c) != 1)
        return 0;
    p->kind = byte(base + 0xe0);
    for (unsigned i = 0; i < 2; i++)
        for (unsigned j = 0; j < 4; j++)
            p->parameters[i][j] = half(base + 20 + 8 * i + 2 * j);
    p->midpoint = word(base + 0x80);
    p->step = half(base + 0x84);
    p->duty = word(0x900f0020);
    return CX_STOCK_PANEL;
}
unsigned cx_read_stock(uint32_t signature, struct cx_power* power, struct cx_panel* panel) {
    for (unsigned i = 0; i < sizeof layouts / sizeof layouts[0]; i++) {
        const struct layout* l = layouts + i;
        if (signature == l->signature && word(0x10000020) == signature) {
            unsigned flags = power ? battery(l, power) : 0;
            if (panel)
                flags |= display(l, panel);
            return flags;
        }
    }
    return 0;
}

/* The instantaneous PWM duty may be temporarily dimmed or off. Copy the
 * selected level from the stock screen owner, relative to its midpoint. */
int cx_capture_backlight(struct cx_panel* panel) {
    uint32_t signature = word(0x10000020);
    for (unsigned i = 0; panel && i < sizeof layouts / sizeof layouts[0]; ++i) {
        const struct layout* l = layouts + i;
        if (signature != l->signature || !display(l, panel) || panel->kind >= 2)
            continue;
        const uint16_t* v = panel->parameters[panel->kind];
        int32_t step = (int16_t)v[3];
        uint32_t lo = v[0] < v[1] ? v[0] : v[1], hi = v[0] > v[1] ? v[0] : v[1];
        panel->duty = panel->midpoint + word(l->panel + 0x70);
        if (lo <= 0x100 || hi > 0x1ff || lo == hi || panel->duty < lo || panel->duty > hi ||
            v[2] != panel->midpoint || v[2] < lo || v[2] > hi || v[3] != panel->step || !step ||
            (step > 0) != (v[1] > v[0]))
            return -1;
        return 0;
    }
    return -1;
}
