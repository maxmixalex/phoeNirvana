/* Read-only model observation of actual ARM gateway execution.
 * No CPU state is restored or substituted by this observer.
 */
struct pnsg_observation_frame {
    bool active = false;
    uint32_t entry = 0, target = 0, sp = 0, cpsr = 0, control = 0, ttbr = 0, domain = 0;
    uint32_t registers[8] = {}, operation = 0;
    uint64_t step = 0, nanoseconds = 0, calls = 0;
};
static pnsg_observation_frame pnsg_inner_frame, pnsg_outer_frame;

static bool pnsg_observe_frame(pnsg_observation_frame &frame, uint32_t pc,
                              const char *label, bool request_abi) {
    if (!frame.entry) return false;
    if (frame.active && pc == (frame.target & ~1u)) {
        const uint32_t expected_cpsr = (frame.cpsr & ~0x20u) | ((frame.target & 1u) ? 0x20u : 0u);
        bool valid = arm.reg[13] == frame.sp &&
            (get_cpsr() & 0xffu) == (expected_cpsr & 0xffu) &&
            arm.control == frame.control && arm.translation_table_base == frame.ttbr &&
            arm.domain_access_control == frame.domain;
        for (unsigned i = 0; i < 8; ++i) valid = valid && arm.reg[i + 4] == frame.registers[i];
        ++frame.calls;
        if (trace_file && (!valid || frame.calls <= 64 || frame.operation >= 3)) {
            fprintf(trace_file,
                "{\"kind\":\"si3-gateway-return\",\"layer\":\"%s\",\"call\":%" PRIu64
                ",\"op\":%u,\"result\":%u,\"state_restored\":%s,\"guest_instructions\":%" PRIu64
                ",\"guest_ns\":%" PRIu64 ",\"cpsr\":%u,\"ttbr\":%u}\n",
                label, frame.calls, frame.operation, arm.reg[0], valid ? "true" : "false",
                steps - frame.step, guest_now_ns() - frame.nanoseconds,
                get_cpsr(), arm.translation_table_base);
        }
        frame.active = false;
        if (!valid) {
            stop_reason = "si3-gateway-state-restoration-failed";
            pnsi_failed = true;
            exiting = true;
            return true;
        }
    }
    if (pc == frame.entry) {
        if (frame.active) {
            stop_reason = "si3-gateway-reentrant-call";
            pnsi_failed = true;
            exiting = true;
            return true;
        }
        frame.active = true;
        frame.target = arm.reg[14];
        frame.sp = arm.reg[13];
        frame.cpsr = get_cpsr();
        frame.control = arm.control;
        frame.ttbr = arm.translation_table_base;
        frame.domain = arm.domain_access_control;
        frame.step = steps;
        frame.nanoseconds = guest_now_ns();
        frame.operation = arm.reg[1];
        if (request_abi) {
            uint32_t op = 0;
            if (!pnsi_guest_bytes(arm.reg[0] + 8, reinterpret_cast<unsigned char *>(&op), 4, false)) {
                stop_reason = "si3-gateway-request-observation-failed";
                pnsi_failed = true;
                exiting = true;
                return true;
            }
            frame.operation = op;
        }
        for (unsigned i = 0; i < 8; ++i) frame.registers[i] = arm.reg[i + 4];
    }
    return false;
}

static bool pnsg_observe(uint32_t pc) {
    return pnsg_observe_frame(pnsg_inner_frame, pc, "address-space", true) ||
           pnsg_observe_frame(pnsg_outer_frame, pc, "complete-call", false);
}
