/* SPDX-License-Identifier: MIT
 * One-shot close for the first-generation CX resident. No reset or UI policy.
 * The caller owns the task after detach and must not resume ordinary file I/O.
 */
#include "cx64_inner_return.h"
#include "cx64_outer_return.h"

#define BIT(n) (1u << (n))
#define VOLUME(letter) BIT((letter) - 'A')

int32_t pn_cx_release_host(void) {
    const struct pnret_cx64_inner_receipt* r = &pnret_cx64_inner_receipt;
    const uint32_t required =
        VOLUME('A') | VOLUME('E') | VOLUME('H') | VOLUME('J') | VOLUME('K') | VOLUME('L');
    uint32_t devices =
        BIT(0) | BIT(1) | BIT(3) | BIT(4) | BIT(5) | BIT(6) | BIT(7) | BIT(8) | BIT(9);
    if (r->unmounted & VOLUME('M'))
        devices |= BIT(10);
    if (r->unmounted & VOLUME('I'))
        devices |= BIT(2);
    if (r->stage != 6 || r->result || (r->unmounted & required) != required ||
        (r->unmounted & ~(required | VOLUME('I') | VOLUME('M'))) || r->removed != devices ||
        r->sync.task != r->task || r->logger.task != r->task || r->sync.commit_called != 1 ||
        r->sync.commit_status || r->sync.release_fault ||
        r->logger.close_after != r->logger.close_before + 1u ||
        pnlog_cx64_closes.calls != r->logger.close_after || pnlog_cx64_closes.sticky_error)
        return PNOUT_ERR_CONTEXT;
    return pnret_cx64_outer_close(&pnret_cx64_outer_receipt);
}

__attribute__((section(".text.close_storage"))) int32_t pn_cx_close_storage(void) {
    struct pnret_cx64_inner_receipt* r = &pnret_cx64_inner_receipt;
    int32_t result = pnret_cx64_inner_quiesce(r);
    if (!result)
        result = pnret_cx64_inner_sync(r);
    if (!result)
        result = pnret_cx64_inner_detach(r);
    if (result)
        return result;
    return pn_cx_release_host();
}

#ifdef PNRET_LINKED_STORAGE
#include "outer_bindings.h"
/* The model stops here on a failed close, or after a storage-only run.
 * A requested return goes through the guest's original restart service. */
__attribute__((noinline, noreturn)) void pn_cx_close_complete(int32_t status) {
    for (;;)
        __asm__ volatile("nop" : : "r"(status));
}

void pn_cx_menu_detach(void) {
    int32_t status = pn_cx_close_storage();
#if PNOUT_RESTART
    extern void pnret_cx64_native_restart(void) __attribute__((noreturn));
    if (status == 0)
        pnret_cx64_native_restart();
#endif
    pn_cx_close_complete(status);
}
#endif
