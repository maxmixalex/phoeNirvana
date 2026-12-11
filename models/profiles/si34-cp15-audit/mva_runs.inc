/* Host-only, lossless compression of consecutive CP15 MVA observations.
 * This is a PRE-EFFECT hook. It neither performs nor suppresses a guest MCR.
 * Only the exact observed c8,c7,1 opcode and aligned +1024 streams use this
 * encoding. All other instructions retain the original bounded site map.
 */
static uint64_t pn_mva_hooks, pn_mva_compressed_hooks, pn_mva_records;
static struct {
    uint32_t pc, insn, first, last;
    uint64_t ordinal, count;
} pn_mva_run;

static void pn_mva_flush() {
    if (!pn_mva_run.count) return;
    int result = fprintf(pn_audit_file,
        "{\"kind\":\"cp15-write-run\",\"encoding\":\"mva-u32-step1024-v1\","
        "\"pc_raw\":%u,\"insn\":%u,\"first_value\":%u,\"stride\":1024,"
        "\"count\":%" PRIu64 ",\"last_value\":%u,\"first_hook_ordinal\":%" PRIu64 ","
        "\"before_next_event_seq\":%" PRIu64 ",\"observation\":\"pre-effect-hook\"}\n",
        pn_mva_run.pc, pn_mva_run.insn, pn_mva_run.first, pn_mva_run.count,
        pn_mva_run.last, pn_mva_run.ordinal, pn_audit_seq + 1);
    if (result < 0 || ferror(pn_audit_file)) _exit(91);
    ++pn_mva_records;
    pn_mva_run.count = 0;
}

static bool pn_mva_observe(uint32_t pc, uint32_t insn, uint32_t value) {
    ++pn_mva_hooks;
    if (insn != 0xee080f37u || (value & 1023u)) {
        pn_mva_flush();
        return false;
    }
    if (pn_mva_run.count && pn_mva_run.pc == pc && pn_mva_run.insn == insn &&
        pn_mva_run.count < (UINT64_C(1) << 22) &&
        uint64_t(pn_mva_run.last) + 1024 == uint64_t(value)) {
        ++pn_mva_run.count;
        pn_mva_run.last = value;
    } else {
        pn_mva_flush();
        pn_mva_run.pc = pc;
        pn_mva_run.insn = insn;
        pn_mva_run.first = pn_mva_run.last = value;
        pn_mva_run.ordinal = pn_mva_hooks;
        pn_mva_run.count = 1;
    }
    ++pn_mva_compressed_hooks;
    return true;
}

static void pn_mva_coverage() {
    int result = fprintf(pn_audit_file,
        "{\"kind\":\"cp15-run-coverage\",\"encoding\":\"mva-u32-step1024-v1\","
        "\"observed_hooks\":%" PRIu64 ",\"compressed_hooks\":%" PRIu64 ","
        "\"run_records\":%" PRIu64 ",\"pending_hooks\":%" PRIu64 ","
        "\"scope\":\"pre-effect-observations-not-confirmed-execution\","
        "\"guest_semantics_changed\":false}\n",
        pn_mva_hooks, pn_mva_compressed_hooks, pn_mva_records, pn_mva_run.count);
    if (result < 0 || ferror(pn_audit_file)) _exit(91);
}
