/* SPDX-License-Identifier: MIT
 * Disposable Firebird test snapshot only. Use a stock file handle to import
 * from the test harness. No flash controller commands or guest execution. */
#include "writeselect.h"
#include <stdint.h>

#ifndef APPEND_AT
#define APPEND_AT 0u
#endif
#define REPORT ((volatile uint32_t*)0x13c10000u)
#define SRC 0x12400000u
#define APP_BYTES (0x80000u + FILE_BYTES)
extern void* stock_alloc(unsigned);
extern void stage_free(void*);
extern void* open_file(const char*, const char*);
extern unsigned write_file(const void*, unsigned, unsigned, void*);
extern int close_file(void*);
extern int flush_file(void*);
extern long tell_file(void*);
extern int seek_file(void*, long, int);
extern int stock_mkdir(const char*, unsigned);
static void ensure_parent(void) {
    char path[sizeof(SELECTED_NAME)];
    for (unsigned k = 0; k < sizeof(path); ++k)
        path[k] = SELECTED_NAME[k];
    for (unsigned i = sizeof("/documents/") - 1; i < sizeof(path); i++) {
        if (path[i] != '/')
            continue;
        path[i] = 0;
        (void)stock_mkdir(path, 0700);
        path[i] = '/';
    }
}
__attribute__((section(".entry"))) void run(void) {
    void* buffer = stock_alloc(APP_BYTES);
    const uintptr_t base = (uintptr_t)buffer;
    REPORT[0] = (uint32_t)base;
    if (!buffer)
        return;
    if (base > SRC || base + APP_BYTES < SRC + FILE_BYTES)
        goto release;
    REPORT[1] = 1;
    ensure_parent();
    void* out = open_file(SELECTED_NAME, APPEND_AT ? "r+b" : "wb");
    if (!out)
        goto release;
    REPORT[1] = 2;
    if (APPEND_AT && seek_file(out, APPEND_AT, 0)) {
        close_file(out);
        goto release;
    }
    unsigned offset = 0;
    while (offset < FILE_BYTES) {
        unsigned n = FILE_BYTES - offset;
        if (n > (128u << 10))
            n = 128u << 10;
        unsigned sent = write_file((const uint8_t*)SRC + offset, 1, n, out);
        REPORT[2] = offset + sent;
        if (sent != n)
            goto close;
        offset += n;
    }
    REPORT[1] = 3;
    REPORT[3] = (unsigned)tell_file(out) - APPEND_AT;
    REPORT[4] = (unsigned)flush_file(out);
close:
    REPORT[5] = (unsigned)close_file(out);
    if (REPORT[1] == 3 && REPORT[3] == FILE_BYTES && !REPORT[4] && !REPORT[5])
        REPORT[1] = 100;
    /* Do not carry a spare copy of the file in free heap into the next test. */
    for (unsigned i = 0; i < FILE_BYTES; i += 4)
        ((volatile unsigned*)SRC)[i / 4] = 0;
release:
    stage_free(buffer);
}
