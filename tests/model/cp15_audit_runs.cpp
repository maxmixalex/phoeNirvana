// The actual candidate flash/audit code is compiled, not a reimplementation.
// This exercises host observation encoding only; it executes no guest MCR.
#define main pn_original_backend_main
#include "backend_regression.cpp"
#undef main

static bool pn_test_fail_coverage;
extern "C" int __wrap_fprintf(FILE *stream, const char *format, ...) {
    if (pn_test_fail_coverage && strstr(format, "\"kind\":\"cp15-run-coverage\"")) {
        errno = EIO;
        return -1;
    }
    va_list arguments;
    va_start(arguments, format);
    int result = vfprintf(stream, format, arguments);
    va_end(arguments);
    return result;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    unsetenv("PN_NAND_DELTA");
    setenv("PN_NAND_AUDIT", argv[1], 1);
    setenv("PN_NAND_AUDIT_MAX_SITES", "2", 1);
    std::string mode = argv[2];
    arm.reg[15] = 0xa40000a0u;
    if (mode == "full") {
        for (uint64_t i = 0; i < (UINT64_C(1) << 22); ++i)
            pn_audit_cp15(0xee080f37u, uint32_t(i << 10));
        // Wrap must start a second record, never overflow a run's endpoint.
        pn_audit_cp15(0xee080f37u, 0);
        pn_audit_cp15(0xee080f37u, 1024);
    } else if (mode == "mixed") {
        const uint32_t values[] = {0,1024,2048,0,0,4096,8192,9216};
        for (uint32_t value : values) pn_audit_cp15(0xee080f37u, value);
        pn_audit_controller(0x80000000, 5);
        arm.reg[15] = 0xa40000a4u;
        pn_audit_cp15(0xee080f37u, 10240);
        pn_audit_cp15(0xee080f37u, 11264);
        pn_audit_cp15(0xee080f37u, 7); // Unaligned: exact old site-map fallback.
        pn_audit_cp15(0xee070f9au, 3);
        pn_audit_cp15(0xee070f9au, 3);
        pn_audit_cp15(0xee080f37u, 12288);
        pn_audit_command(0xff); // A real observer event flushes the pending run.
    } else if (mode == "overflow") {
        pn_audit_cp15(0xee070f9a,0);
        pn_audit_cp15(0xee070f9a,1);
        pn_audit_cp15(0xee070f9a,1);
        pn_audit_cp15(0xee070f9a,2);
        return 99;
    } else if (mode == "tail-failure") {
        pn_audit_cp15(0xee080f37u, 0);
        pn_test_fail_coverage = true;
    } else if (mode == "io-failure") {
        pn_audit_cp15(0xee080f37u, 0);
        assert(close(fileno(pn_audit_file)) == 0);
        pn_audit_cp15(0xee070f9au, 3);
        return 99;
    } else {
        return 98;
    }
    assert(sizeof(pn_mva_run) + sizeof(pn_mva_hooks) +
           sizeof(pn_mva_compressed_hooks) + sizeof(pn_mva_records) == 56);
    pn_audit_finish();
    return 0;
}
