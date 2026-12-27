/* SPDX-License-Identifier: MIT
 * Return to the original OS, paired with the 6.4 non-CAS close module.
 * Both Nest and final close have a reversible admission step. An established
 * lease, attempted publication or ownership transfer must never be undone.
 * Never re-enter the guest UI after teardown has started.
 */
#include "cx64_inner_return.h"
#include "cx64_outer_return.h"
#include "../../save_service/pn_guest_ui64.h"
#include "../../save_service/pn_guest_64.h"
#include "pn_stage_record.h"

#define INNER pnret_cx64_inner_receipt
#define OUTER pnret_cx64_outer_receipt
#define RETURN_TAG 0x52540000u
enum step { PREVIEW = 1, QUIESCE, SYNC, DETACH, RELEASE, RESTART, CANCEL };
extern int pn_cx_close_storage(void);
extern int pn_cx_release_host(void);
extern int pn_cx_nest_entry(void*, unsigned);
extern void pnret_cx64_native_restart(void) __attribute__((noreturn));
extern void pn_cx_stop_screen(uint32_t);
static void busy_dialog(void* parent);

static void mark(unsigned step, int status, unsigned fatal) {
    struct pn_stage_record r;
    uint32_t cpsr, masked;
    __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    masked = cpsr | 0xc0u;
    __asm__ volatile("msr cpsr_c,%0" : : "r"(masked) : "memory");
    pn_stage_read(&r);
    if (pn_stage_record_matches_build(&r) && !r.word[7]) {
        r.word[11] = RETURN_TAG | step;
        r.word[12] = (uint32_t)status;
        if (status) {
            r.word[8] = INNER.stage;
            r.word[9] = OUTER.stage;
            r.word[10] = INNER.lease.open_files;
            r.word[13] = INNER.last_object;
        }
        if (fatal)
            r.word[7] = RETURN_TAG | ((0u - (uint32_t)status) & 0xffffu);
        pn_stage_publish(&r);
    }
    __asm__ volatile("msr cpsr_c,%0" : : "r"(cpsr) : "memory");
}

static __attribute__((noreturn)) void stop(unsigned step, int status) {
    mark(step, status, 1);
    __asm__ volatile("mrs r0,cpsr\norr r0,r0,#0xc0\nmsr cpsr_c,r0" ::: "r0", "memory");
    pn_cx_stop_screen(RETURN_TAG | ((0u - (uint32_t)status) & 0xffffu));
    for (;;)
        __asm__ volatile("nop");
}

int pn_cx_return_preview(void* parent, unsigned operation) {
    mark(PREVIEW, 0, 0);
    int status = pn_cx_nest_entry(parent, operation);
    if (status) {
        mark(CANCEL, status, 0);
        if (status == PNNS_BUSY || status == PNNS_ACTIVE_FILES || status == PNLOG_BUSY)
            busy_dialog(parent);
    }
    return status;
}

int pn_cx_return_sync(struct pnret_cx64_inner_receipt* r) {
    mark(SYNC, 0, 0);
    return pnret_cx64_inner_sync(r);
}

int pn_cx_return_detach(struct pnret_cx64_inner_receipt* r) {
    mark(DETACH, 0, 0);
    return pnret_cx64_inner_detach(r);
}

int pn_cx_return_release(void) {
    mark(RELEASE, 0, 0);
    return pn_cx_release_host();
}

void pn_cx_return_failed(void) {
    stop(RESTART, PNOUT_ERR_RESTART);
}

static int unwind(int status, struct pnlog_cx64_receipt* log, struct pnns_cx64_lease* l) {
    if (l->active || l->release_fault || l->teardown_transferred || l->preemption_changed ||
        l->drive_acquired || l->list_acquired || l->owner_entered)
        return 0;
    if (status == PNNS_BUSY || status == PNNS_ACTIVE_FILES) {
        /* The namespace owner has already unwound the attempt. A pause
         * belongs to this caller only after the real log task acknowledged. */
        if (l->result != status || log->state != 2 || log->result || pnlog_cx64_resume(log))
            return 0;
    } else if (status == PNINNER_FILES) {
        /* A document appeared between the menu check and quiesce.
         * No request has been sent to the logger. */
        if (log->task || log->state || log->result)
            return 0;
    } else if (status != PNLOG_BUSY || log->state || log->result != status)
        return 0;
    return 1;
}

/* paused_transfer keeps its logger and recursive lease on the stack. The
 * paired Thumb caller treats all three refusal codes as a cancelled return
 * and leaves return_ready clear. Other failures remain terminal. */
_Static_assert(sizeof(struct pnlog_cx64_receipt) == 36 && sizeof(struct pnns_cx64_lease) == 124,
               "Nest admission frame");
__attribute__((used)) static int nest_refusal(int status, struct pnlog_cx64_receipt* log,
                                              struct pnns_cx64_lease* lease) {
    if (status == PNINNER_FILES || !unwind(status, log, lease))
        stop(PREVIEW, status);
    return status;
}

/* Only the outbound menu caller may unwind. Preserve the original behavior
 * for boot recovery and other users of the same paused_transfer routine. */
__attribute__((naked)) void pn_cx_nest_error(void) {
    __asm__ volatile("ldr r3, [sp,#164]\n"
                     "ldr r2, =pn_cx_outbound_caller\n"
                     "cmp r2, r3\n"
                     "ldrne r3, =pn_cx_nest_stop\n"
                     "bxne r3\n"
                     "mov r1, sp\n"
                     "add r2, sp, #36\n"
                     "bl nest_refusal\n"
                     "add sp, sp, #160\n"
                     "pop {r4,pc}\n");
}

void pn_cx_return_gate(void* parent) {
    mark(QUIESCE, 0, 0);
    int status = pn_cx_close_storage();
    if (!status) {
        mark(RESTART, 0, 0);
        pnret_cx64_native_restart();
    }
    if (INNER.stage != 0x80000001u || INNER.result != status ||
        !unwind(status, &INNER.logger, &INNER.lease)) {
        uint32_t stage = INNER.stage & 0x7fffffffu;
        stop(stage < 2 ? QUIESCE : stage == 2 ? SYNC : stage < 6 ? DETACH : RELEASE, status);
    }
    mark(CANCEL, status, 0);
    for (unsigned i = 0; i < sizeof(INNER) / sizeof(uint32_t); ++i)
        ((volatile uint32_t*)&INNER)[i] = 0;
    busy_dialog(parent);
}

static void busy_dialog(void* parent) {
    const char* lang = ((const char* (*)(void))PNGUI_LANGUAGE)();
    int zh = lang && lang[0] == 'z' && lang[1] == 'h';
    static const char dialog_id[] = "DLG PHOE - Storage busy";
    const uint32_t config[2] = {(uint32_t)(uintptr_t)dialog_id, 0};
    ((void (*)(void*, const uint16_t*, const uint16_t*, const uint32_t*))PNG_SHOW_DIALOG_BOX2)(
        parent, u"phoeNirvana",
        zh ? u"文件仍在使用。请先关闭文件或等待传输完成，再试一次。"
           : u"Storage is busy. Close open files or wait for transfers to finish, then try again.",
        config);
}
