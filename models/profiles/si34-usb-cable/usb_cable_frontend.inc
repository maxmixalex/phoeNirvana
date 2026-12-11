/* External input scheduling/receipts only. Included in the pinned frontend. */
struct PnCableEvent {
    uint64_t at, applied_ns, step;
    bool present, attempted;
    pn_usb_cable_receipt receipt;
};
static std::vector<PnCableEvent> pn_cable_events;
static bool pn_cable_failed;
static bool pn_cable_add(uint64_t at, uint32_t present) {
    if (present > 1 || pn_cable_events.size() >= 64 ||
        (!pn_cable_events.empty() && at <= pn_cable_events.back().at)) return false;
    pn_cable_events.push_back({at, 0, 0, bool(present), false, {}});
    return true;
}
static void pn_cable_record(FILE *out, const PnCableEvent &e) {
    const auto &r = e.receipt;
    fprintf(out, "{\"kind\":\"usb-vbus-input\",\"profile\":\"cm-b-device-vbus/1\","
        "\"requested_ns\":%" PRIu64 ",\"applied_ns\":%" PRIu64 ",\"step\":%" PRIu64 ","
        "\"present\":%s,\"attempted\":%s,\"status\":%d,"
        "\"controller\":%u,\"mode\":%u,\"known_modes\":%u,\"missing_gates\":%u,"
        "\"otg_before\":%u,\"otg_after\":%u,\"latched_edges\":%u,"
        "\"irq_before\":%u,\"irq_after\":%u,"
        "\"time_basis\":\"guest-scheduler-ns\",\"poll_period_ns\":10000000,"
        "\"electrical_timing_qualified\":false,\"guest_state_directly_written\":false}",
        e.at, e.applied_ns, e.step, e.present ? "true" : "false",
        e.attempted ? "true" : "false", r.status, r.controller, r.mode,
        r.known_modes, r.missing_gates, r.otg_before, r.otg_after,
        r.latched_edges, r.irq_before, r.irq_after);
}
static void pn_cable_poll(uint64_t now) {
    for (auto &e : pn_cable_events) if (!e.attempted && now >= e.at) {
        e.attempted = true; e.applied_ns = now; e.step = steps;
        if (usblink_connected || usblink_state || usblink_sending ||
                usblink_queue_size() || !nnse_host_packets.empty()) {
            e.receipt.status = PN_CABLE_HOST_BUSY;
            e.receipt.present = e.present;
            e.receipt.mode = pn_usbmode_value(0);
            e.receipt.known_modes = pn_usbmode_known_mask();
            e.receipt.missing_gates = pn_usb_pmu_missing(0);
            e.receipt.otg_before = e.receipt.otg_after = usb.otgsc;
            e.receipt.irq_before = e.receipt.irq_after = !!(intr.active & (1u << INT_USB));
        } else pn_usb_vbus_event(0, e.present, &e.receipt);
        if (trace_file) { pn_cable_record(trace_file, e); fputc('\n', trace_file); }
        if (e.receipt.status < 0) {
            pn_cable_failed = true;
            stop_reason = "usb-vbus-input-refused-before-effect";
            exiting = true;
            return;
        }
    }
}
static bool pn_cable_complete(void) {
    if (pn_cable_failed) return false;
    for (const auto &e : pn_cable_events) if (!e.attempted) return false;
    return true;
}
static void pn_cable_summary(FILE *out) {
    fprintf(out, ",\"usb_vbus_profile\":\"cm-b-device-vbus/1\",\"usb_vbus_events_complete\":%s,\"usb_vbus_events\":[",
        pn_cable_complete() ? "true" : "false");
    for (size_t i = 0; i < pn_cable_events.size(); ++i) {
        if (i) fputc(',', out);
        pn_cable_record(out, pn_cable_events[i]);
    }
    fputc(']', out);
}
