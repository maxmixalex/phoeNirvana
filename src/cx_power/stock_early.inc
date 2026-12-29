/* SPDX-License-Identifier: MIT
 * First-generation 3.1 through 4.0.0. The calibration ready word precedes
 * the seven pairs, and the panel owner has just one brightness profile.
 * The BattMon layout and conversion policy changed together in 3.9.1.
 */
/* Called only after the stock capture identified a supported release. */
enum cx_adc_policy cx_stock_adc_policy(uint32_t signature) {
    const struct cx_early_layout* l = early_layout(signature);
    return l ? l->policy : CX_ADC_LOW_REFERENCE;
}

static unsigned early_battery(const struct cx_early_layout* l, struct cx_power* p) {
    uint32_t m = l->monitor;
    int direct = l->policy == CX_ADC_DIRECT;
    uint32_t event = m + (direct ? 0xd8 : 0x108);
    if (word(l->features + 0x24) != 0x4c9e5f91 || word(l->calibration) != 1 ||
        word(l->calibration + 0x48) != 0x53454d41 ||
        word(m + (direct ? 0xb0 : 0x40)) != 0x53454d41 || word(event) != 0x45564e54 ||
        word(m + (direct ? 0x21c : 0x218)) != 0x53454d41)
        return 0;
    p->features = word(l->features + 8);
    /* No reference field exists before 3.9.1. A unity ratio preserves
     * the calibrated pack channel. Don't read the next driver's table. */
    p->adc.nominal = direct ? 1 : 100;
    p->adc.reference = direct ? 1 : word(l->scale + 32);
    read_calibration(p, l->scale + 4, l->calibration + 4);
    p->battery.low_count = word(m + (direct ? 0x1e0 : 0));
    p->battery.low_flag = byte(m + (direct ? 0xf0 : 4));
    p->battery.ready = (word(event + 12) >> 16) & 1u;
    p->battery.held_mv = word(m + (direct ? 0xa0 : 0x30));
    read_filters(p, m + (direct ? 0 : 0x5c));
    /* The original charge task has no compatible late charger state. */
    p->mode = direct ? 0 : byte(m + 0x234);
    p->source = direct ? 0 : byte(l->scale + 0x1f4);
    p->power_flags = direct ? 0 : word(m + 0x304);
    read_charger_lines(p);
    return CX_STOCK_POWER;
}

static unsigned early_display(const struct cx_early_layout* l, struct cx_panel* panel) {
    uint32_t b = l->panel;
    if (word(l->panel_ref) != b || word(b + 4) != 0x00f00140 || word(b + 0x58) != b + 4 ||
        byte(b + 0x5c) != 1)
        return 0;
    read_panel(panel, b + 12, b + 0x70, 0, 1);
    return CX_STOCK_PANEL;
}

static unsigned early_stock(uint32_t signature, struct cx_power* power, struct cx_panel* panel) {
    const struct cx_early_layout* l = early_layout(signature);
    if (!l)
        return 0;
    unsigned result = power ? early_battery(l, power) : 0;
    return panel ? result | early_display(l, panel) : result;
}

static int early_backlight(uint32_t signature, struct cx_panel* panel) {
    const struct cx_early_layout* l = early_layout(signature);
    if (!l || !early_display(l, panel))
        return -1;
    return selected_backlight(panel, l->panel + 0x60);
}
