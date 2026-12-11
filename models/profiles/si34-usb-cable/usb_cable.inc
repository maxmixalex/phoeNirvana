/* Included after usb_int_check in a verified COPY of usb.c. No guest address,
 * CPU register, packet, TD, USBSTS, PORTSC or firmware flag is written here.
 * NXP UM10362 table 127 describes the shared OTG IP's comparator/edge bits.
 * It does not qualify the electrical thresholds or PMU of the TI CM ASIC. */
static uint32_t pn_usb_cable_reset_inputs(void) {
    const uint32_t inputs = usb.otgsc & 0x1f00u;
    /* External inputs survive a controller/CPU reset. They already occupy
     * serialized usb_state fields; no hidden cable state or snapshot suffix.
     * A fresh process has no initialized inputs and keeps the pinned model's
     * established default. Only canonical B-device endpoints are extended. */
    return inputs == 0x0f00u || inputs == 0x1100u ? inputs : 0x0f00u;
}

int pn_usb_vbus_event(unsigned controller, bool present,
                      pn_usb_cable_receipt *receipt) {
    pn_usb_cable_receipt r = {0};
    r.controller = controller;
    r.present = present;
    r.mode = pn_usbmode_value(controller);
    r.known_modes = pn_usbmode_known_mask();
    r.missing_gates = pn_usb_pmu_missing(controller);
    r.otg_before = r.otg_after = usb.otgsc;
    r.irq_before = r.irq_after = !!(intr.active & (1u << INT_USB));
    if ((product & ~0xfu) != 0x110u) r.status = PN_CABLE_MODEL;
    else if (controller != 0) r.status = PN_CABLE_CONTROLLER;
    else if ((r.known_modes & 3u) != 3u) r.status = PN_CABLE_MODE_UNKNOWN;
    else if ((r.mode & 3u) != 2u) r.status = PN_CABLE_MODE;
    else if ((pn_usbmode_value(1) & 3u) != 0u) r.status = PN_CABLE_SECONDARY_ACTIVE;
    else if (r.missing_gates) r.status = PN_CABLE_GATED;
    else if ((usb.otgsc & 0x1f00u) != 0x0f00u &&
             (usb.otgsc & 0x1f00u) != 0x1100u) r.status = PN_CABLE_LEVELS;
    else {
        const uint32_t old_levels = usb.otgsc & 0x1e00u;
        const uint32_t new_levels = present ? 0x0e00u : 0x1000u;
        /* AVV/ASV/BSV latch on either edge; BSEIS only on falling VBUS
         * (BSE rises). ID, 1ms, data-pulse and prior W1C bits are retained. */
        r.latched_edges = ((old_levels ^ new_levels) & 0x0e00u) << 8;
        if (!(old_levels & 0x1000u) && (new_levels & 0x1000u))
            r.latched_edges |= 0x00100000u;
        r.status = old_levels == new_levels ? PN_CABLE_UNCHANGED : PN_CABLE_APPLIED;
        if (r.status == PN_CABLE_APPLIED) {
            usb.otgsc = (usb.otgsc & ~0x1e00u) | new_levels | r.latched_edges;
            usb_int_check();
            r.otg_after = usb.otgsc;
            r.irq_after = !!(intr.active & (1u << INT_USB));
        }
    }
    if (receipt) *receipt = r;
    return r.status;
}
