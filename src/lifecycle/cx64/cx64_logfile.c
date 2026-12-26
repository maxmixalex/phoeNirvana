/* SPDX-License-Identifier: MIT
 * File-backed raw device below the guest's own LFTL and LOGFS.
 * Only the fixed-size virtual disk member is opened. The guest keeps its
 * ordinary LOGFS metadata, recovery and wear-leveling services.
 */
#include "../../save_service/pn_guest_lifecycle64.h"
#include <stdint.h>

#if !defined(PN_GUEST_CAS) || PN_GUEST_CAS != 0
#error "Use this standalone backend with the non-CAS 6.4.0.74 guest"
#endif

#define CALL(address, type) ((type)(uintptr_t)(address))
#define ENTRY(name) __attribute__((section(".pnlog." name), noinline, used))

enum { PAGE = 2048, BLOCK_PAGES = 64, BLOCKS = 16, PAGES = BLOCK_PAGES * BLOCKS };
enum { GEOMETRY = 10, ERASE = 12 };

/* These services register the parent, then the guest LFTL child device. */
#define DEVICE_CREATE 0x10494c0cu
#define DEVICE_LOOKUP 0x1049539cu
#define DEVICE_SET 0x10495204u
#define LFTL_CREATE 0x100808f8u
#define MOUNT_FS 0x10499068u

typedef void* (*Open)(const char*, const char*);
typedef int (*Close)(void*);
typedef int (*Seek)(void*, int32_t, int);
typedef int32_t (*Tell)(void*);
typedef uint32_t (*Transfer)(void*, uint32_t, uint32_t, void*);
typedef int (*SetContext)(uint32_t, void*, uint32_t);
typedef int (*GetContext)(uint32_t, void**, uint32_t);
typedef int (*Register)(const char*, const void*, const void*);
typedef int (*Find)(const char*, uint16_t*);
typedef int (*RegisterChild)(const char*, uint16_t, const void*);
typedef int (*Mount)(const char*, const char*, const char*, const void*);

struct raw_driver {
    int (*open)(uint32_t, const char*, const void*);
    int (*close)(uint32_t);
    int (*transfer)(uint32_t, uint32_t, void*, uint32_t, uint32_t);
    int (*control)(uint32_t, uint32_t, uint32_t*);
    int (*status)(uint32_t);
};

struct log_state {
    void* file;
    uint32_t prepared;
    uint32_t failed;
};

static struct log_state state __attribute__((section(".pnlog.state"))) = {0};
static const char path[] = "A:/phoe-log.bin";
static const char parent[] = "pnraw";
static const char child[] = "pnlog";

/* A later fflush or fclose may succeed after a short write. Preserve the
 * first failed mutation until the guest leaves the volume. The close path
 * still owns exactly one release of an open stream. */
static int failed_write(void) {
    state.failed = 1;
    return -1;
}

static int owned(uint32_t id) {
    void* context = 0;
    return CALL(PNGL_DEVICE_OBJECT, GetContext)(id, &context, 0) == 0 && context == &state &&
                   state.file
               ? 0
               : -1;
}

static int valid(uint32_t id) {
    return state.failed ? -1 : owned(id);
}

static int commit(int reopen) {
    void* file = state.file;
    if (!file)
        return -1;
    int flush_error = CALL(PNG_FFLUSH, Close)(file);
    int close_error = CALL(PNG_FCLOSE, Close)(file);
    state.file = 0;
    if (state.failed || flush_error || close_error)
        return failed_write();
    if (reopen) {
        state.file = CALL(PNG_FOPEN, Open)(path, "r+b");
        if (!state.file)
            return failed_write();
    }
    return 0;
}

static int raw_open(uint32_t id, const char* name, const void* arg) {
    (void)name;
    (void)arg;
    return state.file && !state.failed ? CALL(DEVICE_SET, SetContext)(id, &state, 0) : -1;
}

ENTRY("close") int pnlog_raw_close(uint32_t id) {
    if (owned(id))
        return -1;
    int failed = commit(0);
    state.prepared = 0;
    int detached = CALL(DEVICE_SET, SetContext)(id, 0, 0);
    return failed || detached ? failed_write() : 0;
}

static int transfer(uint32_t id, uint32_t page, void* buffer, uint32_t count, uint32_t read) {
    if (!buffer || !count || page >= PAGES || count > PAGES - page || valid(id))
        return -1;
    if (CALL(PNG_FSEEK, Seek)(state.file, (int32_t)(page * PAGE), 0))
        return -1;
    uint32_t size = count * PAGE;
    Transfer op = CALL(read ? PNG_FREAD : PNG_FWRITE, Transfer);
    if (op(buffer, 1, size, state.file) != size)
        return read ? -1 : failed_write();
    return read ? 0 : commit(1);
}

static int erase(uint32_t first, uint32_t count) {
    uint8_t buffer[PAGE];
    for (uint32_t i = first * BLOCK_PAGES; i < (first + count) * BLOCK_PAGES; ++i) {
        int32_t offset = (int32_t)(i * PAGE);
        if (CALL(PNG_FSEEK, Seek)(state.file, offset, 0) ||
            CALL(PNG_FREAD, Transfer)(buffer, 1, PAGE, state.file) != PAGE)
            return -1;
        unsigned n = 0;
        while (n < PAGE && buffer[n] == 0xff)
            ++n;
        if (n != PAGE) {
            for (; n < PAGE; ++n)
                buffer[n] = 0xff;
            if (CALL(PNG_FSEEK, Seek)(state.file, offset, 0) ||
                CALL(PNG_FWRITE, Transfer)(buffer, 1, PAGE, state.file) != PAGE)
                return -1;
        }
        CALL(PNGL_WATCHDOG_POLL, void (*)(void))();
    }
    return commit(1);
}

static int control(uint32_t id, uint32_t request, uint32_t* args) {
    if (!args || valid(id))
        return -1;
    if (request == GEOMETRY) {
        args[0] = PAGE;
        args[1] = PAGES;
        args[2] = BLOCK_PAGES;
        return 0;
    }
    if (request == ERASE) {
        if (!args[1] || args[0] >= BLOCKS || args[1] > BLOCKS - args[0])
            return -1;
        return erase(args[0], args[1]) ? failed_write() : 0;
    }
    return -1;
}

static const struct raw_driver operations = {raw_open, pnlog_raw_close, transfer, control, valid};

ENTRY("prepare") int pn_prepare_file_devices(void) {
    if (state.failed)
        return -1;
    if (state.prepared)
        return state.file ? 0 : -1;
    /* Existing images are provisioned with a 2 MiB member at creation.
     * Never truncate, replace or format an unrecognized file. */
    state.file = CALL(PNG_FOPEN, Open)(path, "r+b");
    if (!state.file)
        return -1;
    if (CALL(PNG_FSEEK, Seek)(state.file, 0, 2) ||
        CALL(PNG_FTELL, Tell)(state.file) != PAGES * PAGE ||
        CALL(DEVICE_CREATE, Register)(parent, &operations, 0)) {
        (void)CALL(PNG_FCLOSE, Close)(state.file);
        state.file = 0;
        return -1;
    }
    uint16_t id = 0;
    static const struct {
        uint32_t start, blocks, pages, bytes;
        char name[16];
    } geometry = {0, BLOCKS, 0, 0, "LOG"};
    if (CALL(DEVICE_LOOKUP, Find)(parent, &id) ||
        CALL(LFTL_CREATE, RegisterChild)(child, id, &geometry))
        /* The parent now owns the stream. Never register it a second time. */
        return failed_write();
    state.prepared = 1;
    return 0;
}

ENTRY("mount") int pn_mount_logfs(void) {
    return pn_prepare_file_devices() == 0 && CALL(MOUNT_FS, Mount)("LOGFS", "L", child, 0) == 0;
}
