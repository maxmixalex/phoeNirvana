/* Included only in the new frontend, after its existing host-only globals. */
#include "prefetch_guard.h"
static PnFetchPolicy pn_fetch_policy={};
static uint64_t pn_fetch_checks;
static bool pn_fetch_stopped;
static uint32_t pn_fetch_stop_pc,pn_fetch_stop_address,pn_fetch_stop_width,pn_fetch_stop_cpsr;
static uint64_t pn_fetch_stop_step;

extern "C" bool pn_before_fetch(uint32_t raw_pc,uint32_t width) {
    if (!pn_fetch_policy.count) return true;
    ++pn_fetch_checks;
    uint32_t address=0;
    if (pn_fetch_permitted(&pn_fetch_policy,raw_pc,width,&address)) return true;
    /* Only host observation/termination changes. In particular, do not align
     * R15, translate/read memory, raise an exception, or modify cpu_events. */
    if (!pn_fetch_stopped) {
        pn_fetch_stopped=true;pn_fetch_stop_pc=raw_pc;pn_fetch_stop_address=address;
        pn_fetch_stop_width=width;pn_fetch_stop_cpsr=get_cpsr();pn_fetch_stop_step=steps;
        if (trace_file) fprintf(trace_file,
            "{\"kind\":\"observer-prefetch-stop\",\"step\":%" PRIu64
            ",\"pc\":%u,\"fetch_address\":%u,\"width\":%u,\"cpsr\":%u,"
            "\"instruction_fetched\":false,\"instruction_executed\":false,\"guest_state_modified\":false}\n",
            steps,raw_pc,address,width,pn_fetch_stop_cpsr);
    }
    stop_reason="observer-prefetch-range";exiting=true;return false;
}

static void pn_fetch_ranges(FILE *out) {
    fputc('[',out);
    for (size_t i=0;i<pn_fetch_policy.count;++i)
        fprintf(out,"%s[%" PRIu64 ",%" PRIu64 "]",i?",":"",
            pn_fetch_policy.ranges[i].first,pn_fetch_policy.ranges[i].limit);
    fputc(']',out);
}
static void pn_fetch_config(FILE *out) {
    if (!out) return;
    fprintf(out,"{\"kind\":\"prefetch-guard-configuration\",\"enabled\":%s,\"allow_ranges\":",
        pn_fetch_policy.count?"true":"false");pn_fetch_ranges(out);
    fputs(",\"before_alignment_and_instruction_fetch\":true,\"virtual_addresses\":true,"
          "\"whole_fetch_must_fit_one_range\":true,\"translated_execution_supported\":false}\n",out);
}
static void pn_fetch_summary(FILE *out) {
    fprintf(out,",\"prefetch_guard\":{\"enabled\":%s,\"allow_ranges\":",
        pn_fetch_policy.count?"true":"false");pn_fetch_ranges(out);
    fprintf(out,",\"checks\":%" PRIu64 ",\"stopped\":%s,\"step\":%" PRIu64
        ",\"pc\":%u,\"fetch_address\":%u,\"width\":%u,\"cpsr\":%u,"
        "\"instruction_fetched_at_stop\":false,\"guest_state_modified_by_guard\":false}",
        pn_fetch_checks,pn_fetch_stopped?"true":"false",pn_fetch_stop_step,
        pn_fetch_stop_pc,pn_fetch_stop_address,pn_fetch_stop_width,pn_fetch_stop_cpsr);
}
