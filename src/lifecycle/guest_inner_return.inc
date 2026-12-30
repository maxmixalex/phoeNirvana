/* SPDX-License-Identifier: MIT
 * Close all mounts under the logger pause and final namespace lease.
 * The surrounding module supplies link names and its Nest calling convention.
 */
#include "../save_service/pn_guest_lifecycle64.h"
#include "../save_service/pn_guest_ui64.h"
#define FN(type, address) ((type)(uintptr_t)(address))
#define VFS PNGL_VFS
#define MOUNTS PNGL_MOUNT
#define DEVICES PNGL_DEVICES
#define MAGIC 0x34524950u
#define A_OPS PNGL_A_OPS
#define ZIP_OPS PNGL_ZIP_OPS
#define LOG_OPS PNGL_LOG_OPS
#define DAF_OPS PNGL_DAF_OPS
#ifndef PNRET_OUTER_RETURN
#define PNRET_OUTER_RETURN 0
#endif

__attribute__((used, section(".rodata.variant")))
const uint32_t PNRET(outer_enabled) = PNRET_OUTER_RETURN;

#ifndef PN_RETURN_LINK
struct PNRET(inner_receipt) PNRET(inner_receipt);
#endif
static uint32_t word(uint32_t a) {
    return *(volatile uint32_t*)(uintptr_t)a;
}
static uint16_t half(uint32_t a) {
    return *(volatile uint16_t*)(uintptr_t)a;
}
static uint8_t byte(uint32_t a) {
    return *(volatile uint8_t*)(uintptr_t)a;
}
static void put(uint32_t a, uint32_t v) {
    *(volatile uint32_t*)(uintptr_t)a = v;
}
static int ram(uint32_t a, uint32_t n) {
    return !(a & 3u) && a >= 0x10000000u && a <= PN_GUEST_RAM_END - n;
}
static int slot(uint32_t a, uint32_t base, uint32_t step, uint32_t count) {
    for (uint32_t i = 0; i < count; i++, base += step)
        if (a == base)
            return 1;
    return 0;
}
static int sem_idle(uint32_t i) {
    uint32_t a = VFS + 40 * i;
    return word(a + 12) == 0x53454d41u && word(a + 24) == 1 && !word(a + 32) && !word(a + 36);
}
static int vfs_idle(void) {
    for (uint32_t i = 0; i < 8; i++)
        if (!sem_idle(i))
            return 0;
    return 1;
}
static int32_t call_result(struct PNRET(inner_receipt) * r, int32_t result) {
    r->native_status = result;
    return result ? PNINNER_NATIVE : 0;
}
static int32_t lock(struct PNRET(inner_receipt) * r, uint32_t i) {
    if (!sem_idle(i))
        return PNINNER_LOCK;
    /* Explicit no-wait obtain, unlike the original VFS wrapper's infinite
     * timeout. A busy lock cannot suspend and let another writer run. */
    return call_result(r, FN(int32_t (*)(uint32_t, uint32_t), PNGL_SEM_TAKE)(VFS + 40 * i, 0));
}
static int32_t unlock(struct PNRET(inner_receipt) * r, uint32_t i) {
    int32_t result = FN(int32_t (*)(uint32_t), PNGL_SEM_RELEASE)(VFS + 40 * i);
    if (result || !sem_idle(i)) {
        r->native_status = result;
        r->release_fault = 1;
        return PNINNER_RELEASE;
    }
    return 0;
}
#ifdef __thumb__
__attribute__((target("arm")))
#endif
static int context(struct PNRET(inner_receipt) * r) {
    uint32_t cpsr;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    return r && r->magic == MAGIC && r->task && word(PNGL_CURRENT) == r->task &&
           word(PNGL_EXECUTE) == r->task && ((cpsr & 31u) == 0x13u || (cpsr & 31u) == 0x1fu) &&
           !(cpsr & 0xc0u) && !byte(r->task + 0x1b) && word(PNGL_LOG_CLOSED) == 1 &&
           !(word(PNGL_LOG_EVENTS) & 1u) && byte(PNGL_LOGGER_STATE) == 7 && r->logger.state == 2 &&
           !r->logger.result && !PNLOG(closes).sticky_error;
}
static int32_t failed(struct PNRET(inner_receipt) * r, int32_t error) {
    r->result = error;
    r->stage |= 0x80000000u;
    return error;
}

int32_t PNRET(inner_quiesce)(struct PNRET(inner_receipt) * r) {
    if (!r || r->magic || r->stage)
        return PNINNER_CONTEXT;
    r->magic = MAGIC;
    r->stage = 1;
    if (FN(uint32_t (*)(void), PNGUI_CURRENT_DOCUMENT)())
        return failed(r, PNINNER_FILES);
    int32_t result = PNLOG(pause)(&r->logger);
    if (result)
        return failed(r, result);
    r->task = r->logger.task;
    result = PNNS(acquire)(&r->lease);
    if (result)
        return failed(r, result);
    if (!context(r))
        return failed(r, PNINNER_CONTEXT);
#ifdef PNRET_NEST_DISPATCH
    /* The combined dispatcher consumes the approval and returns a status. */
    result = FN(int (*)(void*, uint32_t), PNRET_NEST_DISPATCH)(&r->lease, 2);
    if (result)
        return failed(r, result);
#elif defined(PN_NEST_RUNTIME)
    /* A separately linked Nest returns a detailed publication result. */
    result = pnnest_cm24_before_return(&r->lease);
    if (result != PNNEST_OK && result != PNNEST_ABSENT && result != PNNEST_PENDING_DURABILITY &&
        result != PNNEST_CONFLICT && result != PNNEST_LIMIT)
        return failed(r, result);
#endif
    r->stage = 2;
    return 0;
}

int32_t PNRET(inner_sync)(struct PNRET(inner_receipt) * r) {
    if (!context(r) || r->stage != 2 || !r->lease.active)
        return PNINNER_CONTEXT;
    int32_t result = PNFS(sync)(&r->sync);
    if (result)
        return failed(r, result);
    r->stage = 3;
    return 0;
}

/* Native ZIP/LOG unmounts ignore some heap-release returns. These adapters
 * preserve their sequence but stop at the first actual error. No freed object
 * is retried. The ZIP archive free API is void and has no success status. */
static int32_t driver_unmount(struct PNRET(inner_receipt) * r, uint32_t ops, uint16_t h) {
    if (ops != ZIP_OPS && ops != LOG_OPS)
        return call_result(r, FN(int32_t (*)(uint16_t), word(ops + 8))(h));
    uint32_t object = 0;
    int32_t result = FN(int32_t (*)(uint16_t, uint32_t*), PNGL_VOLUME_GET)(h, &object);
    if (result)
        return call_result(r, result);
    if (!ram(object, ops == ZIP_OPS ? 0x28 : 0x10))
        return PNINNER_IDENTITY;
    if (ops == ZIP_OPS)
        FN(void (*)(uint32_t), PNGL_ARCHIVE_RELEASE)(word(object + 0x1c));
    uint32_t offset = ops == ZIP_OPS ? 0x24 : 0xc;
    if (word(object + offset)) {
        result = FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(word(object + offset));
        if (result)
            return call_result(r, result);
        put(object + offset, 0);
    }
    put(object, 0);
    *(volatile uint16_t*)(uintptr_t)(object + 4) = 0;
    result = FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(object);
    if (result)
        return call_result(r, result);
    return call_result(r, FN(int32_t (*)(uint16_t, uint32_t), PNGL_VOLUME_SET)(h, 0));
}

/* The original helper drops the array deallocation result and only retains the last
 * callback error. Preserve its exact 64-slot ownership model while checking
 * every release. A missing array has no allocation to release. The REL CWD
 * callback also discards its allocator result; expand that two-call adapter. */
static int32_t clear_users(struct PNRET(inner_receipt) * r, uint16_t h, uint32_t ops) {
    uint32_t d = 0;
    int32_t result = FN(int32_t (*)(uint16_t, uint32_t*), PNGL_USERS_GET)(h, &d);
    if (result)
        return call_result(r, result);
    if (h >= 40 || d != PNGL_USERS + 36u * h)
        return PNINNER_IDENTITY;
    uint32_t array = word(d + 8);
    if (!array)
        return 0;
    if (!ram(array, 256))
        return PNINNER_IDENTITY;
    for (uint32_t i = 0; i < 64; i++)
        if (word(array + 4 * i)) {
            if (ops == A_OPS) {
                result = FN(int32_t (*)(void), PNGL_REL_USER_RELEASE)();
                if (!result)
                    result = FN(int32_t (*)(uint32_t), PNGL_USER_RELEASE)(word(array + 4 * i));
            } else
                result =
                    FN(int32_t (*)(uint16_t, uint32_t), word(ops + 0x64))(h, word(array + 4 * i));
            if (result)
                return call_result(r, result);
            put(array + 4 * i, 0);
        }
    result = FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(array);
    if (result)
        return call_result(r, result);
    result = lock(r, 5);
    if (result)
        return result;
    put(d + 8, 0);
    return unlock(r, 5);
}

static int32_t unmount(struct PNRET(inner_receipt) * r, char letter, uint32_t expected_ops) {
    if (!context(r) || !vfs_idle())
        return PNINNER_CONTEXT;
    uint32_t m = FN(uint32_t (*)(int32_t), PNGL_MOUNT_LOOKUP)(letter - 'A');
    if (!m)
        return 0; /* An absent optional resource mount needs no operation. */
    if (!slot(m, MOUNTS, 40, 20) || word(m) != expected_ops || word(m + 12) != 1 ||
        word(m + 16) != 1 || half(m + 20) != (uint32_t)(letter - 'A'))
        return PNINNER_IDENTITY;
    uint32_t device = word(m + 8), driver = word(m + 4);
    uint16_t h = half(m + 22);
    if (!ram(device, 44) || !ram(driver, 16) || !word(device + 28) || !word(driver + 12))
        return PNINNER_IDENTITY;
    r->last_object = m;
    int32_t result = lock(r, 2);
    if (result)
        return result;
    result = driver_unmount(r, expected_ops, h);
    if (result)
        goto release;
    put(m + 28, 0);
    result = lock(r, 3);
    if (result)
        goto release;
    put(device + 28, word(device + 28) - 1);
    result = unlock(r, 3);
    if (result)
        goto release;
    result = lock(r, 1);
    if (result)
        goto release;
    put(driver + 12, word(driver + 12) - 1);
    result = unlock(r, 1);
    if (result)
        goto release;
    result = clear_users(r, h, expected_ops);
    if (result)
        goto release;
    put(m + 16, 0);
    put(m + 12, word(m + 12) & ~1u);
release:
    if (unlock(r, 2))
        return PNINNER_RELEASE;
    if (result)
        return result;
    result = call_result(r, FN(int32_t (*)(uint32_t, uint32_t, uint32_t),
                               PNGL_SET_EVENTS)(PNGL_VOLUME_EVENTS, 8, 0));
    if (result || !vfs_idle())
        return result ? result : PNINNER_RELEASE;
    if (FN(uint32_t (*)(int32_t), PNGL_MOUNT_LOOKUP)(letter - 'A'))
        return PNINNER_IDENTITY;
    r->unmounted |= 1u << (letter - 'A');
    return 0;
}

static int32_t device_close(struct PNRET(inner_receipt) * r, uint32_t d, uint16_t h) {
    uint32_t close = word(d + 4);
    if (close != PNGL_DEVICE_ARCHIVE_CLOSE && close != PNGL_DEVICE_LOG_CLOSE)
        return call_result(r, FN(int32_t (*)(uint16_t), PNGL_DEVICE_CLOSE)(h));
    uint32_t object = 0;
    int32_t result =
        FN(int32_t (*)(uint16_t, uint32_t*, uint32_t), PNGL_DEVICE_OBJECT)(h, &object, 0);
    if (result)
        return call_result(r, result);
    if (!ram(object, close == PNGL_DEVICE_ARCHIVE_CLOSE ? 0x10c : 0x428))
        return PNINNER_IDENTITY;
    if (close == PNGL_DEVICE_ARCHIVE_CLOSE && !byte(object)) {
        result = FN(int32_t (*)(uint32_t), PNG_FCLOSE)(word(object + 0x108));
        if (result)
            return call_result(r, result);
    }
    if (close == PNGL_DEVICE_LOG_CLOSE && word(object + 0x424)) {
        result = FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(word(object + 0x424));
        if (result)
            return call_result(r, result);
    }
    return call_result(r, FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(object));
}

static int32_t remove_device(struct PNRET(inner_receipt) * r, const char* name,
                             uint32_t expected_close, uint32_t bit) {
    if (!context(r) || !vfs_idle())
        return PNINNER_CONTEXT;
    int32_t result = lock(r, 3);
    if (result)
        return result;
    uint32_t d = 0;
    result = call_result(r, FN(int32_t (*)(const char*, uint32_t*), PNGL_DEVICE_FIND)(name, &d));
    if (result)
        goto release;
    if (!slot(d, DEVICES, 44, 40) || word(d + 24) != 1 || word(d + 28) ||
        word(d + 4) != expected_close) {
        result = PNINNER_IDENTITY;
        goto release;
    }
    r->last_object = d;
    result = device_close(r, d, half(d + 20));
    if (result)
        goto release;
    result = call_result(r, FN(int32_t (*)(uint32_t), PNGL_DEVICE_REMOVE)(d));
release:
    if (unlock(r, 3))
        return PNINNER_RELEASE;
    if (result)
        return result;
    result = call_result(r, FN(int32_t (*)(uint32_t, uint32_t, uint32_t),
                               PNGL_SET_EVENTS)(PNGL_VOLUME_EVENTS, 2, 0));
    if (result || !vfs_idle() || word(d + 24) || word(d + 28))
        return result ? result : PNINNER_IDENTITY;
    r->removed |= bit;
    return 0;
}

int32_t PNRET(inner_detach)(struct PNRET(inner_receipt) * r) {
    if (!context(r) || r->stage != 3 || !r->lease.active)
        return PNINNER_CONTEXT;
    int32_t result = PNNS(drop_for_teardown)(&r->lease);
    if (result)
        return failed(r, result);
    r->stage = 4;
    if (!context(r) || !vfs_idle())
        return failed(r, PNINNER_CONTEXT);
    /* Reject any mount outside the observed resource/log/inner-A graph. */
    const uint32_t allowed = (1u << 0) | (1u << 4) | (1u << 7) | (1u << 8) | (1u << 9) |
                             (1u << 10) | (1u << 11) | (1u << 12);
    for (uint32_t i = 0; i < 20; i++) {
        uint32_t m = MOUNTS + 40 * i;
        if (word(m + 12) & 1u) {
            uint32_t n = half(m + 20);
            if (n >= 26 || !(allowed & (1u << n)))
                return failed(r, PNINNER_IDENTITY);
        }
    }
    result = unmount(r, 'L', LOG_OPS);
    if (result)
        return failed(r, result);
    result = remove_device(r, "pnlog", PNGL_DEVICE_LOG_CLOSE, 1);
    if (result)
        return failed(r, result);
    result = remove_device(r, "pnraw", PNGL_RAW_CLOSE, 2);
    if (result)
        return failed(r, result);
    if (word(PNGL_LOG_BACKING) || word(PNGL_LOG_PREPARED))
        return failed(r, PNINNER_IDENTITY);
    /* The logo service may keep an in-memory ZIP mounted on M:.
     * Its zrm device shares the native ZIP driver and has no file to close. */
    if (FN(uint32_t (*)(int32_t), PNGL_MOUNT_LOOKUP)('M' - 'A')) {
        result = unmount(r, 'M', ZIP_OPS);
        if (result)
            return failed(r, result);
        result = remove_device(r, "zrm12", PNGL_DEVICE_ARCHIVE_CLOSE, 1u << 10);
        if (result)
            return failed(r, result);
    }
    const char letters[] = {'I', 'J', 'H', 'E'};
    const char* const devices[] = {"zfl08", "zfl09", "zfl07", "zfl04"};
    for (uint32_t i = 0; i < 4; i++) {
        uint32_t exists = FN(uint32_t (*)(int32_t), PNGL_MOUNT_LOOKUP)(letters[i] - 'A');
        if (!exists && i == 0)
            continue;
        result = unmount(r, letters[i], ZIP_OPS);
        if (result)
            return failed(r, result);
        result = remove_device(r, devices[i], PNGL_DEVICE_ARCHIVE_CLOSE, 4u << i);
        if (result)
            return failed(r, result);
    }
    result = unmount(r, 'K', DAF_OPS);
    if (result)
        return failed(r, result);
    result = remove_device(r, "dfa00", PNGL_DEVICE_DFA_CLOSE, 64);
    if (result)
        return failed(r, result);
    result = remove_device(r, "dfa", PNGL_DEVICE_DFA_CLOSE, 128);
    if (result)
        return failed(r, result);
    r->stage = 5;
    result = PNFS(sync)(&r->sync);
    if (result)
        return failed(r, result);
    result = unmount(r, 'A', A_OPS);
    if (result)
        return failed(r, result);
    /* The original runtime's exact native fx callbacks are supplied at build
     * time from its pinned gateway ELF; both registered aliases must close. */
    result = remove_device(r, "fx000", PNRET_FX_CLOSE, 256);
    if (result)
        return failed(r, result);
    result = remove_device(r, "fx0", PNRET_FX_CLOSE, 512);
    if (result)
        return failed(r, result);
    if (word(PNGL_DRIVE) || !vfs_idle())
        return failed(r, PNINNER_IDENTITY);
    for (uint32_t i = 0; i < 20; i++)
        if (word(MOUNTS + 40 * i + 12) & 1u)
            return failed(r, PNINNER_IDENTITY);
    r->stage = 6;
    r->result = 0;
#if PN_AFTER_DETACH
    /* The old A: is now closed, but the host is still mounted. Only the
     * optional launcher's read-only picker may use the gateway here. */
    FN(void (*)(void), PN_AFTER_DETACH)();
#endif
    return 0;
}

#ifndef PN_RETURN_LINK
__attribute__((noinline, noreturn)) void PNRET(inner_complete)(void) {
    /* Diagnostic stop marker. This is not a reboot and cannot return to UI. */
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0" ::: "r0", "memory");
    for (;;)
        __asm__ volatile("nop");
}
__attribute__((noinline, noreturn)) void PNRET(inner_failed)(void) {
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0" ::: "r0", "memory");
    for (;;)
        __asm__ volatile("nop");
}
__attribute__((section(".text.entry"), noreturn)) void PNRET(inner_probe)(void) {
    struct PNRET(inner_receipt)* r = &PNRET(inner_receipt);
    if (PNRET(inner_quiesce)(r) || PNRET(inner_sync)(r) || PNRET(inner_detach)(r))
        PNRET(inner_failed)();
#if PNRET_OUTER_RETURN
    FN(void (*)(void), PNRET_OUTER_ENTRY)();
    PNRET(inner_failed)();
#else
    PNRET(inner_complete)();
#endif
}
#endif
