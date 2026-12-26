/* SPDX-License-Identifier: MIT
 * The guest owns battery thresholds, final notifications and device stop.
 * The CX II PMU request can return without turning off a first-generation
 * CPU. Use the existing paired shutdown and original-OS recovery only for
 * this last, irreversible request. No charger or display command is issued.
 */
#include "cx_capture_power.h"
#include "cx_final_bindings.h"
#include "pn_watchdog_reset.h"

#define WORD(a) (*(volatile uint32_t*)(uintptr_t)(a))
struct cx_final_record {
    int32_t native, closed;
    uint32_t stage, sequence, calls;
};
volatile struct cx_final_record cx_final_record;

__attribute__((noinline,noreturn)) void cx_final_return_stock(void) {
    /* No suspend context is being returned to. */
    WORD(0x90030000u) = 0;
    pn_watchdog_reset_original();
}

/* Called by 1010733c, after the guest's final device broadcast. The
 * original caller has already masked IRQ and FIQ. No task acquisition,
 * UI, new document writes or guest-level detach occurs in this path. */
__attribute__((section(".cx.final"))) int cx_final(void) {
    volatile struct cx_final_record* r = &cx_final_record;
    uint32_t cpsr, ttbr;
    int rc = ((int (*)(void))0x10104938u)();
    r->native = rc;
    if (rc != -4 || r->stage)
        return rc;
    __asm__ volatile("mrs %0,cpsr\n mrc p15,0,%1,c2,c0,0":"=r"(cpsr),"=r"(ttbr));
    if ((cpsr & 0xffu) != 0xd3u || ttbr != 0xa4004000u ||
        (WORD(0x900a0000u) & 0x00ffffffu) != 0x101u)
        return rc;
    const struct pn_platform_identity* p = (const void*)(0x10000000u + CX_POWER_ID_OFFSET);
    if (!pn_platform_identity_valid(p) || p->manufacturing_product != PN_BOARD_CX ||
        p->original_OS_signature != CX_POWER_ORIGINAL || p->build_tag0 != CX_POWER_GUEST ||
        p->build_tag1 != CX_POWER_ORIGINAL)
        return rc;
    r->stage = 1;
    if (WORD(PNOUT_CONFIG) != 0x33475350u || WORD(PNOUT_BUSY) || WORD(PNOUT_FAULT) ||
        WORD(PNOUT_CLOSED) || WORD(PNOUT_READY) != 1 || WORD(PNOUT_REQUEST+28) == ~0u)
        return rc;
    r->calls = WORD(PNOUT_CALLS);
    r->sequence = WORD(PNOUT_REQUEST+28);
    r->closed = ((int (*)(void))PNOUT_SHUTDOWN)();
    if (r->closed || WORD(PNOUT_READY) || WORD(PNOUT_CLOSED) != 1 ||
        WORD(PNOUT_BUSY) || WORD(PNOUT_FAULT) || WORD(PNOUT_CALLS) != r->calls+1 ||
        WORD(PNOUT_REQUEST+8) != 4 || WORD(PNOUT_REQUEST+12) != PNOUT_EPOCH ||
        WORD(PNOUT_REQUEST+28) != r->sequence+1 || WORD(PNOUT_REQUEST+32) ||
        WORD(PNOUT_LIFECYCLE) != 3 || WORD(PNOUT_PHYSICAL) != 4 || WORD(PNOUT_RELEASE) != 1 ||
        WORD(PNOUT_RELEASE+4) != 4 || WORD(PNOUT_RELEASE+20) || WORD(PNOUT_RELEASE+24) ||
        WORD(PNOUT_RELEASE+28) || (WORD(PNOUT_CONTROLLER) & 1u) ||
        (WORD(PNOUT_NAND) & 0xc1u) != 0x40u)
        return rc;
    r->stage = 2;
    cx_final_return_stock();
}
