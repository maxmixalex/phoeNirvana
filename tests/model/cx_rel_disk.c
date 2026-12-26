/* SPDX-License-Identifier: MIT
 * Firebird-only. Called from a GUI task snapshot with stock REL running.
 * The harness loads this into unoccupied scratch. No flash or ROM images
 * are part of the test. Never run this as a native calculator executable.
 */
#include "pnst_rel31_flush.h"
#include "rel31_file_service.h"
#include "stock31_selected.h"
#include "resident_init31_platform.h"

#define REPORT ((volatile int32_t*)0x13810000)
#define STEP(n, expr)                                                                              \
    do {                                                                                           \
        REPORT[0] = (n);                                                                           \
        int32_t result = (expr);                                                                   \
        REPORT[n] = result;                                                                        \
        if (result)                                                                                \
            return;                                                                                \
    } while (0)
#if defined(PNST_SEED_BYTES)
#define IMAGE ((const uint8_t*)0x12500000)
#include "pn_cx_disk.h"
#include "pn_instance.h"
static int32_t setup(char path[128]) {
    char queue[128], decoded[128];
    if (!pn_cx_disk_paths(path, queue, SELECTED_LAUNCHER, SELECTED_NAME) ||
        !pn_instance_path(decoded, queue))
        return -1;
    for (unsigned i = 0; path[i] || decoded[i]; ++i)
        if (path[i] != decoded[i])
            return -2;
    /* This fixture owns only components below the mounted Documents root. */
    typedef int32_t (*attr_fn)(uint8_t*, const char*);
    attr_fn attributes = (attr_fn)PN_STOCK31_ATTRIBUTES;
    REPORT[25] = 0;
    for (unsigned i = sizeof("A:\\documents\\") - 1; queue[i]; i++) {
        if (queue[i] != '\\')
            continue;
        queue[i] = 0;
        uint8_t attr = 0;
        int32_t rc = attributes(&attr, queue);
        if (rc == -3024) {
            rc = ((int32_t (*)(const char*))PN_STOCK31_MKDIR)(queue);
            if (!rc)
                rc = attributes(&attr, queue);
        }
        if (rc || (attr & 0x1eu) != 0x10u)
            return rc ? rc : -3;
        ++REPORT[25];
        queue[i] = '\\';
    }
    return REPORT[25] == 3 ? 0 : -4;
}
#else
#define COUNT 5
#define BYTES (PNST_DATA_OFFSET + COUNT * PNST_SECTOR_BYTES)
#define IMAGE ((uint8_t*)0x13820000)
static const char path[] = "A:\\documents\\pnst-cx-test.tns";
static const uint8_t uuid[16] = "pnst-cx-test";
#endif
typedef int32_t (*rel_open)(uint16_t, const char*, uint16_t, uint16_t);
typedef int32_t (*rel_fd)(int32_t);
typedef int32_t (*rel_write)(int32_t, const void*, int32_t);
#ifndef PNST_SEED_BYTES
static int32_t lease(void* instance, uint32_t epoch) {
    return instance && epoch == 1 ? 0 : -1;
}
#endif
static int32_t check_device(void* unused) {
    (void)unused;
    const uint32_t* interface = (const uint32_t*)PNR31_NTM_INTERFACE;
    if (interface[0] != PNR31_CONTROLLER || interface[1] != PNR31_APERTURE ||
        (interface[2] & 0xffffu) != 1u)
        return -1;
    REPORT[32] = *(volatile uint32_t*)PNR31_CONTROLLER;
    if (!PNR31_CONTROLLER_ACTIVE(REPORT[32]))
        return -1;
    uint32_t status = 0;
    ((void (*)(const void*, uint32_t*))PNR31_NAND_SAMPLE)(interface, &status);
    REPORT[31] = (int32_t)status;
    return (status & 0xc1u) == 0x40u ? 0 : -1;
}
static int32_t flush_file(int32_t fd) {
    uintptr_t file = 0, context = 0;
    if (fd < 0 || fd > 65535 || ((int32_t (*)(void))PNR31_REL_READY)())
        return -1;
    if (((int32_t (*)(uint16_t, uintptr_t*, uintptr_t*))PNR31_REL_RESOLVE)(fd, &file, &context))
        return -1;
    REPORT[28] = *(uint16_t*)file;
    REPORT[29] = *(uint16_t*)(context + 12);
    REPORT[30] = ((int32_t (*)(uintptr_t))PNR31_REL_RELEASE)(context);
    if (!(REPORT[28] & 4) || REPORT[29] != 0xfa7 || REPORT[30] != 1)
        return -1;
    return ((rel_fd)PNSC_REL31_FLUSH)(fd);
}
#ifndef PNST_SEED_BYTES
#ifndef PNST_REOPEN
static int32_t copy_in(void* owner, uint32_t off, const void* data, uint32_t len) {
    if (off > *(uint32_t*)owner || len > *(uint32_t*)owner - off)
        return -1;
    for (uint32_t i = 0; i < len; i++)
        IMAGE[off + i] = ((const uint8_t*)data)[i];
    return 0;
}
static int32_t copy_out(void* owner, uint32_t off, void* data, uint32_t len) {
    if (off > *(uint32_t*)owner || len > *(uint32_t*)owner - off)
        return -1;
    for (uint32_t i = 0; i < len; i++)
        ((uint8_t*)data)[i] = IMAGE[off + i];
    return 0;
}
static int32_t memory_barrier(void* owner) {
    return owner ? 0 : -1;
}
static int32_t size(void* owner, uint32_t* n) {
    *n = *(uint32_t*)owner;
    return 0;
}
static int32_t resize(void* owner, uint32_t n) {
    if (n != BYTES || *(uint32_t*)owner)
        return -1;
    *(uint32_t*)owner = n;
    return 0;
}
static const struct pnst_io memory = {copy_out, copy_in, memory_barrier, size, resize};
#endif
static uint8_t pattern(unsigned i) {
    return (i * 73u + 31u) ^ (i >> 9) ^ (i >> 4);
}
#endif
__attribute__((section(".entry"))) void start(void) {
#ifndef PNST_SEED_BYTES
    struct pnst_context ctx;
    struct pnst_rel31_binding binding = {0};
    struct pnst_rel31_flush barrier = {0};
    struct pnst_rel31_owner file = {0};
#endif
    if (!pn_stock31_matches(*(volatile uint32_t*)0x10000020, 0x100, 0x4000000))
        return;
    int32_t fd;
#ifndef PNST_REOPEN
#ifdef PNST_SEED_BYTES
    char path[128];
    STEP(1, setup(path));
    uint32_t length = PNST_SEED_BYTES;
#else
    uint32_t length = 0;
    STEP(1, pnst_format_strict(&ctx, &memory, &length, uuid, COUNT));
#endif
    REPORT[0] = 2;
    fd = pn_stock31_open_readonly(0, path);
    REPORT[2] = fd;
    if (fd >= 0) {
        ((rel_fd)PNSC_REL31_CLOSE)(fd);
        return;
    }
    if (fd != -3024)
        return;
    REPORT[0] = 3;
    REPORT[3] = fd = ((rel_open)PNSC_REL31_OPEN)(0, path, 0x102, 0x100);
    if (fd < 0)
        return;
    REPORT[0] = 4;
    REPORT[4] = ((rel_write)PNSC_REL31_WRITE)(fd, IMAGE, length);
    if (REPORT[4] != (int32_t)length)
        return;
    STEP(5, flush_file(fd));
    STEP(6, check_device(0));
    STEP(7, ((rel_fd)PNSC_REL31_CLOSE)(fd));
#endif
#ifndef PNST_SEED_BYTES
    REPORT[0] = 8;
    REPORT[8] = fd = ((rel_open)PNSC_REL31_OPEN)(0, path, 2, 0x100);
    if (fd < 0)
        return;
    STEP(9, pnst_rel31_flush_configure(&barrier, flush_file, 1, lease, &file, check_device, 0));
    STEP(10, pnst_rel31_configure(&file, pnst_rel31_pinned_native(), fd, 1, lease, &file,
                                  pnst_rel31_flush_commit, &barrier,
                                  PNST_REL31_PROVEN_FLUSH_AND_LOWER));
    STEP(11, pnst_rel31_bind(&binding, &file, 1));
    STEP(12, pnst_rel31_open_context(&ctx, &binding, uuid, COUNT));
#ifndef PNST_REOPEN
    for (unsigned i = 0; i < 8192; i++)
        IMAGE[i] = pattern(i);
    STEP(13, pnst_write_journaled(&ctx, 2, 1, IMAGE, 4));
#endif
    for (unsigned i = 0; i < 8192; i++)
        IMAGE[i] = 0;
    STEP(14, pnst_read(&ctx, 1, IMAGE, 4));
    REPORT[0] = 15;
    for (unsigned i = 0; i < 8192; i++)
        if (IMAGE[i] != pattern(i)) {
            REPORT[15] = i;
            return;
        }
    REPORT[16] = (int32_t)ctx.last_txid;
    REPORT[17] = (int32_t)ctx.generation;
    REPORT[18] = (int32_t)barrier.commits;
    if (ctx.last_txid != 2)
        return;
#ifndef PNST_CUT_AFTER_COMMIT
    STEP(19, pnst_close(&ctx));
    STEP(20, ((rel_fd)PNSC_REL31_CLOSE)(fd));
#endif
#endif
    REPORT[0] = 100;
}
