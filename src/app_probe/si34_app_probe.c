/* Bounded ordinary C application diagnostics. No firmware or loader changes. */
#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#ifdef PN_PROBE_NDLESS
#include <libndls.h>
#endif

#ifndef PN_PROBE_SUITE
#define PN_PROBE_SUITE "core"
#endif
/* Host-only failure builds exercise the same cleanup paths. */
#ifndef PN_PROBE_TEST_FAIL_ALLOC_AT
#define PN_PROBE_TEST_FAIL_ALLOC_AT 0
#endif
#if defined(PN_PROBE_NDLESS) && PN_PROBE_TEST_FAIL_ALLOC_AT
#error "Allocation fault builds are host-only"
#endif

static FILE *report;
static unsigned failures, owned_allocations, owned_data_files, alloc_calls;
static int initialized = 0x13579;
static unsigned zero_initialized[16];
static char run_dir[512];

static void event(const char *name, const char *status, uint64_t value)
{
    if (fprintf(report, "{\"case\":\"%s\",\"status\":\"%s\",\"value\":%" PRIu64 "}\n",
                name, status, value) < 0 || fflush(report))
        ++failures;
}

static int check(const char *name, int passed, uint64_t value)
{
    if (!passed) ++failures;
    event(name, passed ? "PASS" : "FAIL", value);
    return passed;
}

static int allocation_allowed(void)
{
    ++alloc_calls;
    return alloc_calls != PN_PROBE_TEST_FAIL_ALLOC_AT;
}

static void *allocate(size_t size)
{
    void *p = allocation_allowed() ? malloc(size) : NULL;
    if (p) ++owned_allocations;
    return p;
}

static void release(void *p)
{
    if (p) { --owned_allocations; free(p); }
}

static void delay_ms(unsigned ms)
{
#ifdef PN_PROBE_NDLESS
    msleep(ms);
#else
    struct timespec delay = {(time_t)(ms / 1000), (long)(ms % 1000) * 1000000};
    while (nanosleep(&delay, &delay) && errno == EINTR) {}
#endif
}

static void probe_on_exit(void)
{
    check("exit_owned_allocations", owned_allocations == 0, owned_allocations);
    check("exit_owned_data_files", owned_data_files == 0, owned_data_files);
    event("normal_exit_callback", failures ? "FAIL" : "PASS", failures);
    fclose(report);
}

static int join_path(char *dst, size_t size, const char *name)
{
    int n = snprintf(dst, size, "%s/%s", run_dir, name);
    return n >= 0 && (size_t)n < size;
}

static int open_report(const char *root)
{
    char path[600];
    unsigned i;
    /* mkdir grants ownership; an existing directory is never reused. */
    for (i = 0; i < 1000; ++i) {
        int n = snprintf(run_dir, sizeof(run_dir), "%s/si34-probe-%03u", root, i);
        if (n < 0 || (size_t)n >= sizeof(run_dir)) return 0;
        if (!mkdir(run_dir, 0700)) break;
        if (errno != EEXIST) return 0;
    }
    if (i == 1000 || !join_path(path, sizeof(path), "results.jsonl")) return 0;
    report = fopen(path, "wb");
    if (!report) { rmdir(run_dir); return 0; }
    setvbuf(report, NULL, _IONBF, 0);
    if (atexit(probe_on_exit)) { fclose(report); report = NULL; return 0; }
    return 1;
}

static uint32_t fold_pair(uint32_t a, uint32_t b)
{
    return (a ^ b) + UINT32_C(0x10203040);
}

static void abi_checks(void)
{
    char formatted[80];
    uint32_t endian = 1;
    unsigned i, all_zero = 1;
    uint64_t wide = UINT64_C(0x123456789abcdef0);
    for (i = 0; i < 16; ++i) all_zero &= zero_initialized[i] == 0;
    check("initialized_data", initialized == 0x13579, (unsigned)initialized);
    check("zero_bss", all_zero, sizeof(zero_initialized));
    check("little_endian", *(const uint8_t *)&endian == 1, *(const uint8_t *)&endian);
    check("integer_call", fold_pair(0x11223344, 0xaabbccdd) == UINT32_C(0xcbba2fd9),
          fold_pair(0x11223344, 0xaabbccdd));
    check("uint64_arithmetic", (wide >> 17) * 131072 + (wide & 131071) == wide, wide);
    snprintf(formatted, sizeof(formatted), "%" PRIu64 " %.2f", UINT64_C(4294967301), 0.5);
    check("variadic_format", strcmp(formatted, "4294967301 0.50") == 0, strlen(formatted));
    event("pointer_bits", "OBSERVED", sizeof(void *) * 8);
#ifdef PN_PROBE_NDLESS
    check("arm_pointer_width", sizeof(void *) == 4, sizeof(void *));
#else
    event("arm_abi_execution", "SKIP", 0);
#endif
}

static int pattern_ok(const unsigned char *p, size_t n, unsigned char value)
{
    size_t i;
    for (i = 0; i < n; ++i) if (p[i] != value) return 0;
    return 1;
}

static void heap_checks(void)
{
    static const size_t sizes[] = {1, 7, 8, 31, 1024, 4096, 16384, 65536};
    unsigned i;
    unsigned char *p, *next;
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        p = allocate(sizes[i]);
        if (!check("malloc_success", p != NULL, sizes[i])) continue;
        check("malloc_alignment8", ((uintptr_t)p & 7) == 0, sizes[i]);
        memset(p, (int)i + 17, sizes[i]);
        check("malloc_pattern", pattern_ok(p, sizes[i], (unsigned char)(i + 17)), sizes[i]);
        release(p);
    }
    p = allocation_allowed() ? calloc(16, 16) : NULL;
    if (p) ++owned_allocations;
    if (check("calloc_success", p != NULL, 256)) {
        check("calloc_zero", pattern_ok(p, 256, 0), 256);
        release(p);
    }
    p = allocate(257);
    if (!check("realloc_initial", p != NULL, 257)) return;
    memset(p, 0x5a, 257);
    next = allocation_allowed() ? realloc(p, 513) : NULL;
    if (!check("realloc_growth", next != NULL, 513)) {
        check("realloc_failure_preserves_original", pattern_ok(p, 257, 0x5a), 257);
        release(p);
        return;
    }
    p = next;
    check("realloc_growth_prefix", pattern_ok(p, 257, 0x5a), 257);
    next = allocation_allowed() ? realloc(p, 129) : NULL;
    if (check("realloc_shrink", next != NULL, 129)) p = next;
    check("realloc_shrink_prefix", pattern_ok(p, 129, 0x5a), 129);
    release(p);
}

static void fragmentation_checks(void)
{
    unsigned char *blocks[8] = {0};
    unsigned char *larger[4] = {0};
    unsigned i;
    for (i = 0; i < 8; ++i) {
        blocks[i] = allocate(8192);
        if (!check("fragment_initial", blocks[i] != NULL, i)) goto done;
        memset(blocks[i], (int)i + 31, 8192);
    }
    for (i = 0; i < 8; i += 2) { release(blocks[i]); blocks[i] = NULL; }
    for (i = 0; i < 4; ++i) {
        larger[i] = allocate(12288);
        if (!check("fragment_replacement", larger[i] != NULL, i)) goto done;
        memset(larger[i], (int)i + 51, 12288);
    }
    for (i = 1; i < 8; i += 2)
        check("fragment_retained_pattern", pattern_ok(blocks[i], 8192, (unsigned char)(i + 31)), i);
    for (i = 0; i < 4; ++i)
        check("fragment_new_pattern", pattern_ok(larger[i], 12288, (unsigned char)(i + 51)), i);
done:
    for (i = 0; i < 8; ++i) release(blocks[i]);
    for (i = 0; i < 4; ++i) release(larger[i]);
    event("fragment_max_requested_live_bytes", "OBSERVED", 81920);
    check("heap_owned_released", owned_allocations == 0, owned_allocations);
    event("os_heap_telemetry", "SKIP", 0);
}

static int close_data(FILE **file)
{
    int result = fclose(*file);
    *file = NULL;
    --owned_data_files;
    return check("file_close", result == 0, result != 0);
}

static void file_checks(void)
{
    char first[600], second[600];
    unsigned char data[256], readback[256];
    FILE *file = NULL;
    DIR *dir = NULL;
    struct dirent *entry;
    unsigned i, n, listed = 0;
    int owns_first = 0, owns_second = 0;
    if (!check("file_path", join_path(first, sizeof(first), "payload.bin") &&
               join_path(second, sizeof(second), "renamed.bin"), 0)) return;
    for (i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i ^ 0xa5);
    file = fopen(first, "wb");
    if (!check("file_create", file != NULL, 0)) return;
    ++owned_data_files;
    owns_first = 1;
    for (n = 0; n < 16; ++n)
        if (!check("file_write", fwrite(data, 1, sizeof(data), file) == sizeof(data), n)) goto done;
    if (!check("file_flush", fflush(file) == 0, 0) || !close_data(&file)) goto done;
    file = fopen(first, "rb");
    if (!check("file_reopen", file != NULL, 0)) goto done;
    ++owned_data_files;
    for (n = 0; n < 16; ++n) {
        if (!check("file_read", fread(readback, 1, sizeof(readback), file) == sizeof(readback), n)) goto done;
        if (!check("file_content", memcmp(data, readback, sizeof(data)) == 0, n)) goto done;
    }
    check("file_eof", fgetc(file) == EOF && feof(file) && !ferror(file), 4096);
    if (!check("file_seek", fseek(file, 128, SEEK_SET) == 0, 128)) goto done;
    check("file_seek_content", fgetc(file) == data[128], 128);
    if (!close_data(&file)) goto done;
    if (!check("file_rename_new_target", rename(first, second) == 0, 0)) goto done;
    owns_first = 0;
    owns_second = 1;
    dir = opendir(run_dir);
    if (!check("directory_open", dir != NULL, 0)) goto done;
    while ((entry = readdir(dir)) != NULL) {
        if (!strcmp(entry->d_name, "renamed.bin")) listed = 1;
    }
    check("directory_list_own_file", listed, listed);
    check("directory_close", closedir(dir) == 0, 0);
    dir = NULL;
    file = fopen(first, "rb");
    if (file) ++owned_data_files;
    check("file_missing_rejected", file == NULL, 0);
done:
    if (dir) check("directory_close_cleanup", closedir(dir) == 0, 0);
    if (file) close_data(&file);
    if (owns_first) check("file_remove_owned", remove(first) == 0, 0);
    if (owns_second) check("file_remove_renamed_owned", remove(second) == 0, 0);
}

static void time_checks(void)
{
    struct timeval before, after;
    if (!check("time_before", gettimeofday(&before, NULL) == 0, 0)) return;
    delay_ms(20);
    if (!check("time_after", gettimeofday(&after, NULL) == 0, 0)) return;
    check("time_nondecreasing", after.tv_sec > before.tv_sec ||
          (after.tv_sec == before.tv_sec && after.tv_usec >= before.tv_usec), 20);
    event("time_seconds_advanced", "OBSERVED", (uint64_t)(after.tv_sec - before.tv_sec));
    event("time_usec_after", "OBSERVED", (uint64_t)after.tv_usec);
    event("delay_accuracy_external_observation", "SKIP", 0);
}

static void graphics_checks(void)
{
#ifdef PN_PROBE_NDLESS
    uint16_t *pixels = allocate(320 * 240 * sizeof(*pixels));
    unsigned x, y;
    if (!check("graphics_buffer", pixels != NULL, 153600)) return;
    if (!check("graphics_init", lcd_init(SCR_320x240_565), 0)) {
        lcd_init(SCR_TYPE_INVALID);
        release(pixels);
        return;
    }
    for (y = 0; y < 240; ++y)
        for (x = 0; x < 320; ++x)
            pixels[y * 320 + x] = (x < 160 ? 0xf800 : 0x07e0) | (y >= 120 ? 0x001f : 0);
    lcd_blit(pixels, SCR_320x240_565);
    event("graphics_blit_returned", "OBSERVED", 153600);
    delay_ms(1000);
    check("graphics_restore", lcd_init(SCR_TYPE_INVALID), 0);
    release(pixels);
    event("graphics_visual_orientation", "SKIP", 0);
#else
    event("graphics_target_required", "SKIP", 0);
#endif
}

static void input_checks(void)
{
#ifdef PN_PROBE_NDLESS
    unsigned i, presses = 0, releases = 0;
    int previous = 0;
    for (i = 0; i < 200; ++i) {
        int pressed = any_key_pressed();
        if (pressed && !previous) ++presses;
        if (!pressed && previous) ++releases;
        previous = pressed;
        if (isKeyPressed(KEY_NSPIRE_ESC)) break;
        delay_ms(20);
    }
    event("input_press_transitions", presses ? "OBSERVED" : "SKIP", presses);
    event("input_release_transitions", releases ? "OBSERVED" : "SKIP", releases);
    for (i = 0; i < 100 && any_key_pressed(); ++i) delay_ms(20);
    check("input_keys_released", !any_key_pressed(), i);
    event("os_input_after_return", "SKIP", 0);
#else
    event("input_target_required", "SKIP", 0);
#endif
}

int main(int argc, char **argv)
{
    const char *root, *suite = argc > 2 ? argv[2] : PN_PROBE_SUITE;
    if (argc > 3 || (strcmp(suite, "core") && strcmp(suite, "graphics") && strcmp(suite, "input"))) return 2;
#ifdef PN_PROBE_NDLESS
    root = argc > 1 ? argv[1] : get_documents_dir();
#else
    if (argc < 2) return 2;
    root = argv[1];
#endif
    if (!root || !open_report(root)) return 2;
    event("report_schema", "OBSERVED", 1);
#ifdef PN_PROBE_NDLESS
    event("target_ndless_sdk", "OBSERVED", 1);
    event("reported_ndless_revision", "OBSERVED", nl_ndless_rev());
    event("reported_hwtype", "OBSERVED", nl_hwtype());
    event("reported_hwsubtype", "OBSERVED", nl_hwsubtype());
#else
    event("target_host_libc", "OBSERVED", 1);
#endif
    event("ndless_installation_verification", "SKIP", 0);
    if (!strcmp(suite, "core")) {
        abi_checks();
        heap_checks();
        fragmentation_checks();
        file_checks();
        time_checks();
    } else if (!strcmp(suite, "graphics")) graphics_checks();
    else input_checks();
    check("main_owned_allocations", owned_allocations == 0, owned_allocations);
    check("main_owned_data_files", owned_data_files == 0, owned_data_files);
    event("main_return", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
