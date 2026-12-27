/* SPDX-License-Identifier: MIT
 * Shutdown of the resident filesystem and return through the guest's watchdog.
 * Gateway fields and teardown receipts belong to the current binding.
 */
#include "../save_service/pn_guest_lifecycle64.h"
#include "outer_bindings.h"
#define FN(type, a) ((type)(uintptr_t)(a))
#define WORD(a) (*(volatile uint32_t*)(uintptr_t)(a))
#define BYTE(a) (*(volatile uint8_t*)(uintptr_t)(a))
#define INNER ((const struct PNRET(inner_receipt)*)(uintptr_t)PNOUT_INNER_RECEIPT)
#define WD PNGL_WATCHDOG
#define MAGIC 0x34524f50u

struct PNRET(outer_receipt) PNRET(outer_receipt);
__attribute__((used, section(".rodata.variant")))
const uint32_t PNRET(restart_enabled) = PNOUT_RESTART;
#if defined(PNOUT_CAPACITY_BIND)
/* Linked without LTO in a separate read-only data unit. A common payload's
 * verified SRAM handoff binds this value before the native OS starts. */
extern const uint32_t PNRET(outer_sectors);
#define PNOUT_EXPECTED_SECTORS PNRET(outer_sectors)
#else
#define PNOUT_EXPECTED_SECTORS PNOUT_SECTORS
#endif

static uint32_t ttbr(void) {
    uint32_t v;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(v));
    return v & ~0x3fffu;
}
static int ram(uint32_t p, uint32_t n) {
    return !(p & 3u) && p >= 0x10000000u && p <= PN_GUEST_RAM_END - n;
}
static int context(void) {
    uint32_t v;
    __asm__ volatile("mrs %0,cpsr" : "=r"(v));
    const struct PNRET(inner_receipt)* r = INNER;
    if (((v & 31u) != 0x13u && (v & 31u) != 0x1fu) || (v & 0xc0u) || r->magic != 0x34524950u ||
        r->stage != 6 || r->result || !PNRET_POINTER_OK(r->task, 0x1cu) ||
        WORD(PNGL_CURRENT) != r->task || WORD(PNGL_EXECUTE) != r->task || BYTE(r->task + 0x1b) ||
        r->logger.state != 2 || r->logger.result || r->lease.active ||
        !r->lease.teardown_transferred || r->lease.release_fault || r->sync.result ||
        r->release_fault || WORD(PNGL_DRIVE) || WORD(PNGL_LOG_BACKING) || WORD(PNGL_LOG_PREPARED))
        return 0;
    for (uint32_t i = 0; i < 20; i++)
        if (WORD(PNGL_MOUNT + 40 * i + 12) & 1u)
            return 0;
    for (uint32_t i = 0; i < 40; i++)
        if (WORD(PNGL_DEVICES + 44 * i + 24) || WORD(PNGL_DEVICES + 44 * i + 28))
            return 0;
    for (uint32_t i = 0; i < 8; i++) {
        uint32_t a = PNGL_VFS + 40 * i;
        if (WORD(a + 12) != 0x53454d41u || WORD(a + 24) != 1 || WORD(a + 32) || WORD(a + 36))
            return 0;
    }
    return WORD(PNGL_LOG_CLOSED) == 1 && !(WORD(PNGL_LOG_EVENTS) & 1u) &&
           BYTE(PNGL_LOGGER_STATE) == 7;
}
static int32_t failed(struct PNRET(outer_receipt) * r, int32_t error) {
    r->result = error;
    r->stage |= 0x80000000u;
    return error;
}
static int heap_consistent(void) {
    uint32_t offset = 0, previous = ~0u, blocks = 0, live = 0;
    while (offset < PNOUT_HEAP_BYTES) {
        if (offset > PNOUT_HEAP_BYTES - 16)
            return 0;
        uint32_t a = PNOUT_HEAP + offset, size = WORD(a + 4), used = WORD(a + 8);
        if (WORD(a) != 0x314b4c42u || size < 16 || (size & 15u) ||
            size > PNOUT_HEAP_BYTES - offset - 16 || used > 1 || WORD(a + 12) != previous)
            return 0;
        ++blocks;
        if (used)
            live += size;
        previous = offset;
        offset += 16 + size;
    }
    return offset == PNOUT_HEAP_BYTES && blocks == WORD(PNOUT_STATS + 60) &&
           live == WORD(PNOUT_STATS + 52);
}
static int locks_idle(void) {
    uint32_t live = 0;
    for (uint32_t i = 0; i < 128; i++) {
        uint32_t a = PNOUT_LOCKS + 12 * i, key = WORD(a), count = WORD(a + 4),
                 capacity = WORD(a + 8);
        if (key) {
            if (!capacity || capacity > 128 || count != capacity)
                return 0;
            ++live;
        } else if (count || capacity)
            return 0;
    }
    return live == WORD(PNOUT_STATS + 68);
}
static int gateway_configuration(void) {
    const uint32_t expected[6] = {0x33475350u,         PNOUT_PRIVATE_TTBR, PNOUT_PRIVATE_STACK,
                                  PNOUT_SERVICE_ENTRY, PNOUT_EPOCH,        PNOUT_EXPECTED_SECTORS};
    for (uint32_t i = 0; i < 6; i++)
        if (WORD(PNOUT_CONFIG + 4 * i) != expected[i])
            return 0;
    return 1;
}
int32_t PNRET(outer_close)(struct PNRET(outer_receipt) * r) {
    if (!PNRET_POINTER_OK(r, sizeof(*r)) || r->magic || r->stage)
        return PNOUT_ERR_CONTEXT;
    r->magic = MAGIC;
    r->stage = 1;
    r->task = INNER->task;
    r->ttbr = ttbr();
    if (!context())
        return failed(r, PNOUT_ERR_CONTEXT);
    /* model_boot_disk.c::disk_close uses UINT32_MAX for an empty slot.
     * Descriptor zero is a valid native handle and must still be rejected. */
    if (!gateway_configuration() || WORD(PNOUT_BUSY) || WORD(PNOUT_FAULT) || WORD(PNOUT_CLOSED) ||
        WORD(PNOUT_READY) != 1 || WORD(PNOUT_HANDLES) != 0xffffffffu ||
        WORD(PNOUT_HANDLES + 4) != 0xffffffffu)
        return failed(r, PNOUT_ERR_GATEWAY);
    r->gateway_calls = WORD(PNOUT_CALLS);
    r->sequence = WORD(PNOUT_REQUEST + 28);
    if (r->sequence == ~0u)
        return failed(r, PNOUT_ERR_GATEWAY);
    r->shutdown_status = FN(int32_t (*)(void), PNOUT_SHUTDOWN)();
    if (r->shutdown_status)
        return failed(r, PNOUT_ERR_GATEWAY);
    r->stage = 2;
    if (!context() || ttbr() != r->ttbr || !gateway_configuration() || WORD(PNOUT_BUSY) ||
        WORD(PNOUT_FAULT) || WORD(PNOUT_READY) || WORD(PNOUT_CLOSED) != 1 ||
        WORD(PNOUT_CALLS) != r->gateway_calls + 1 || WORD(PNOUT_HANDLES) != 0xffffffffu ||
        WORD(PNOUT_HANDLES + 4) != 0xffffffffu || WORD(PNOUT_REQUEST) != 0x33524e50u ||
        WORD(PNOUT_REQUEST + 4) != 1 || WORD(PNOUT_REQUEST + 8) != 4 ||
        WORD(PNOUT_REQUEST + 12) != PNOUT_EPOCH || WORD(PNOUT_REQUEST + 16) ||
        WORD(PNOUT_REQUEST + 20) || WORD(PNOUT_REQUEST + 24) ||
        WORD(PNOUT_REQUEST + 28) != r->sequence + 1 || WORD(PNOUT_REQUEST + 32) ||
        WORD(PNOUT_REQUEST + 36))
        return failed(r, PNOUT_ERR_GATEWAY);
    r->physical_state = WORD(PNOUT_PHYSICAL);
    r->heap_live = WORD(PNOUT_STATS + 52);
    r->locks_live = WORD(PNOUT_STATS + 68);
    r->controller = WORD(PNOUT_CONTROLLER);
    r->nand = WORD(PNOUT_NAND);
    /* PL350 bit 5 is a raw interrupt event. A normal AXI read can
     * acknowledge it before release. Check active power (bit 0 clear),
     * completed release and the resident's final NAND STATUS together. */
    if (WORD(PNOUT_STATS) || WORD(PNOUT_STATS + 4) || WORD(PNOUT_STATS + 8) ||
        WORD(PNOUT_STATS + 12) || WORD(PNOUT_STATS + 16) != r->sequence + 1 ||
        WORD(PNOUT_LIFECYCLE) != 3 || r->physical_state != 4 || WORD(PNOUT_PHYSICAL + 4) ||
        WORD(PNOUT_PHYSICAL + 8) || WORD(PNOUT_PHYSICAL + 12) || WORD(PNOUT_PHYSICAL + 16) ||
        WORD(PNOUT_PHYSICAL + 32) || WORD(PNOUT_RELEASE) != 1 || WORD(PNOUT_RELEASE + 4) != 4 ||
        WORD(PNOUT_RELEASE + 20) || WORD(PNOUT_RELEASE + 24) || WORD(PNOUT_RELEASE + 28) ||
        (r->controller & 1u) || (r->nand & 0xc1u) != 0x40u)
        return failed(r, PNOUT_ERR_RELEASE);
    if (!heap_consistent())
        return failed(r, PNOUT_ERR_HEAP);
    if (!locks_idle())
        return failed(r, PNOUT_ERR_LOCKS);
    r->proof = 0x7fu;
    r->stage = 3;
    return 0;
}

__attribute__((noinline, noreturn)) void PNRET(outer_failed)(void) {
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0" ::: "r0", "memory");
    for (;;)
        __asm__ volatile("nop");
}
__attribute__((noinline, noreturn)) void PNRET(outer_complete)(void) {
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0" ::: "r0", "memory");
    for (;;)
        __asm__ volatile("nop");
}

/* These three exact original watchdog call sites retain the original native
 * service and arguments. Only our admitted return path records failures and
 * stops before the service can arm the watchdog. Other original calls retain
 * their existing return behavior; no extra task is closed by this adapter. */
int32_t PNRET(watchdog_terminate)(uint32_t task) {
    struct PNRET(outer_receipt)* r = &PNRET(outer_receipt);
    if (r->stage == 4 && (task != WD + 0x60u || r->cleanup_mask || WORD(task + 12) != 0x5441534bu ||
                          BYTE(task + 0x18) != 2)) {
        failed(r, PNOUT_ERR_RESTART);
        PNRET(outer_failed)();
    }
    int32_t result = FN(int32_t (*)(uint32_t), PNG_TERMINATE_TASK)(task);
    if (r->stage == 4) {
        r->terminate_status = result;
        if (result || task != WD + 0x60u || BYTE(task + 0x18) != 12) {
            failed(r, PNOUT_ERR_RESTART);
            PNRET(outer_failed)();
        }
        r->cleanup_mask |= 1;
    }
    return result;
}
int32_t PNRET(watchdog_delete)(uint32_t task) {
    struct PNRET(outer_receipt)* r = &PNRET(outer_receipt);
    if (r->stage == 4 && (task != WD + 0x60u || r->cleanup_mask != 1 ||
                          WORD(task + 12) != 0x5441534bu || BYTE(task + 0x18) != 12)) {
        failed(r, PNOUT_ERR_RESTART);
        PNRET(outer_failed)();
    }
    int32_t result = FN(int32_t (*)(uint32_t), PNGL_DELETE_TASK)(task);
    if (r->stage == 4) {
        r->delete_status = result;
        if (result || task != WD + 0x60u || WORD(task + 12) || r->cleanup_mask != 1) {
            failed(r, PNOUT_ERR_RESTART);
            PNRET(outer_failed)();
        }
        r->cleanup_mask |= 2;
    }
    return result;
}
int32_t PNRET(watchdog_free)(uint32_t allocation) {
    struct PNRET(outer_receipt)* r = &PNRET(outer_receipt);
    if (r->stage == 4 && (allocation != r->watchdog_stack || r->cleanup_mask != 3)) {
        failed(r, PNOUT_ERR_RESTART);
        PNRET(outer_failed)();
    }
    int32_t result = FN(int32_t (*)(uint32_t), PNG_DMC_DEALLOCATE_MEMORY)(allocation);
    if (r->stage == 4) {
        r->free_status = result;
        if (result || allocation != r->watchdog_stack || r->cleanup_mask != 3) {
            failed(r, PNOUT_ERR_RESTART);
            PNRET(outer_failed)();
        }
        r->cleanup_mask |= 4;
    }
    return result;
}
__attribute__((noinline, noreturn)) void PNRET(native_restart)(void) {
    struct PNRET(outer_receipt)* r = &PNRET(outer_receipt);
    uint32_t stack = WORD(WD + 0x108);
    if (r->stage != 3 || r->result || r->proof != 0x7f || !context() || ttbr() != r->ttbr ||
        BYTE(WD + 0x5c) != 2 || WORD(WD + 0x6c) != 0x5441534bu || BYTE(WD + 0x78) != 2 ||
        WORD(WD + 0xbc) != PNGL_WATCHDOG_ENTRY || !ram(stack, 2048) || WORD(WD + 0x84) != stack ||
        WORD(WD + 0x88) != stack + 2040) {
        failed(r, PNOUT_ERR_RESTART);
        PNRET(outer_failed)();
    }
    r->watchdog_stack = stack;
    r->restart_requested = 1;
    r->stage = 4;
    FN(uint32_t (*)(int32_t), PNG_TCT_LOCAL_CONTROL_INTERRUPTS)(-1);
#ifdef PNOUT_CM31_SERVICE_STOP
    /* Storage is closed and I/F are masked. Clear only the verified CM
     * charge-enable bit; the original restart initializes its own Charge
     * owner. Never replay a GPIO word captured before a USB source change. */
    if (FN(int (*)(void), PNOUT_CM31_SERVICE_STOP)() != 0) {
        /* All storage and watchdog guards above already passed. An
         * unconfirmed pause must hand control to the original firmware;
         * halting here would leave both periodic power owners stopped. */
        r->result = PNOUT_ERR_RESTART;
    }
#endif
    /* Use the original direct restart service after storage closes. */
    FN(void (*)(void), PNGL_WATCHDOG_RESTART)();
    failed(r, PNOUT_ERR_RESTART);
    PNRET(outer_failed)();
}
__attribute__((section(".text.entry"), noreturn)) void PNRET(outer_entry)(void) {
    if (PNRET(outer_close)(&PNRET(outer_receipt)))
        PNRET(outer_failed)();
#if PNOUT_RESTART
    PNRET(native_restart)();
#else
    PNRET(outer_complete)();
#endif
}
