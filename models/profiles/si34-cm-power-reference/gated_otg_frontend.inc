/* Passive diagnostic event and declaration. No guest state is modified. */
extern "C" {
bool pn_gated_otg_diagnostic_enabled = false;
}
static uint64_t pn_gated_otg_reads;
static const uint64_t pn_gated_otg_trace_limit = 64;

extern "C" void pn_gated_otg_diagnostic_read(uint32_t address, uint32_t value,
                                             uint32_t missing) {
    ++pn_gated_otg_reads;
    if (trace_file && pn_gated_otg_reads <= pn_gated_otg_trace_limit)
        fprintf(trace_file,
            "{\"kind\":\"diagnostic-gated-OTG-read\",\"step\":%" PRIu64
            ",\"guest_ns\":%" PRIu64 ",\"pc\":%u,\"address\":%u,\"value\":%u,"
            "\"missing_gates\":%u,\"width\":4,\"write\":false,"
            "\"source\":\"existing-serialized-OTGSC\",\"register_state_changed\":false,"
            "\"clock_domain_modeled\":false,\"physical_accessibility_verified\":false,"
            "\"whole_system_power_qualified\":false}\n",
            steps ? steps - 1 : 0, guest_now_ns(), current_pc, address, value, missing);
}

static void pn_gated_otg_summary(FILE *out) {
    fprintf(out,
        ",\"gated_OTG_diagnostic\":{\"enabled\":%s,\"reads\":%" PRIu64
        ",\"trace_records\":%" PRIu64 ",\"trace_limit\":%" PRIu64
        ",\"only_B0_exact_word_read\":true,\"original_gate_default_preserved\":true,"
        "\"snapshot_state_changed\":false,\"physical_accessibility_verified\":false,"
        "\"clock_domain_modeled\":false,\"whole_system_power_qualified\":false}",
        pn_gated_otg_diagnostic_enabled ? "true" : "false", pn_gated_otg_reads,
        pn_gated_otg_reads < pn_gated_otg_trace_limit ? pn_gated_otg_reads : pn_gated_otg_trace_limit,
        pn_gated_otg_trace_limit);
}
