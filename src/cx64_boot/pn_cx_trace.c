/* SPDX-License-Identifier: MIT
 * A single retained observation, never a boot selector. No file operations
 * or firmware calls are permitted from the diagnostic path. */
#include "pn_stage_record.h"

#define WORD(a) (*(const volatile uint32_t*)(uintptr_t)(a))
#define RECEIPT(i) WORD(0x116e8a80u + (i) * 4u)

extern void pn_cx_stop_screen(uint32_t error);

extern void pn_cx_mount_line(uint32_t count, uint32_t renewals);

/* The imported Nest code has power polls but predates the CM progress
 * callback. Use its four foreground watchdog calls after the lease check.
 * Leave the terminal storage wait and the native OS timer alone. */
extern void pn_cx_watch(void);
extern void pn_cx_tick(void);
void pn_cx_nest_poll(void) {
    pn_cx_watch();
    uint32_t ctrl, table;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(ctrl));
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(table));
    if ((ctrl & 1u) && (table & 0xffffc000u) == 0xa4004000u)
        pn_cx_tick();
}

static void record(unsigned stage, const uint32_t* saved, uint32_t spsr, uint32_t caller) {
    uint32_t argument = saved[1];
    struct pn_stage_record r;
    pn_stage_read(&r);
    if (!pn_stage_record_matches_build(&r) || r.word[7])
        return;
    uint32_t* w = r.word;
    unsigned previous = w[6];
    if (stage == PN_STAGE_GUEST_WINDOW) {
        /* Preview itself polls the guest window. Do not replace a return
         * checkpoint with the already-observed UI or erase wake details. */
        if (previous == PN_STAGE_GUEST_UI && w[11] >> 16u == 0x5254u)
            return;
        unsigned phase = RECEIPT(1);
        if (RECEIPT(0) != 0x52424e50u)
            return;
        if (phase == 1 && !WORD(0x1153b5f8u))
            return;
        if (phase >= 2 && phase <= 4)
            stage = PN_STAGE_GUEST_SAVES;
        else if (phase == 5)
            stage = PN_STAGE_GUEST_DOCUMENTS;
        else if (phase == 6)
            stage = PN_STAGE_GUEST_NEST;
        else if (phase == 8)
            stage = PN_STAGE_GUEST_UI;
        else if (phase != 1)
            return;
    }
    if (stage >= PN_STAGE_GUEST_START && previous > stage)
        return;
    w[6] = stage;
    w[11] = argument;
    w[12] = saved[7];
    w[13] = saved[0];
    if (stage == PN_STAGE_RUNTIME_NATIVE_ERROR || stage < PN_STAGE_GUEST_MOUNT) {
        /* No new peripheral reads from the exception path. */
        __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(w[8]));
        __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(w[9]));
        w[10] = saved[4];
    } else {
        w[8] = WORD(0xc0000010u);
        w[9] = WORD(0xc0000018u);
        w[10] = WORD(0x90060004u);
    }
    if (stage == PN_STAGE_RUNTIME_NATIVE_ERROR) {
        w[7] = 0x5400u | (argument & 255u);
        w[11] = previous;
        if (argument == 11 && (saved[0] & 31u) == 0x17u && WORD(0x113aa7ccu) == saved[7] - 4u) {
            /* At 1042a5d8 the guest pushed r0-r12,lr immediately above
             * our eight words. Leave D as the previous stage and LR_abt. */
            w[8] = caller;
            w[9] = saved[8 + 11];
            w[10] = saved[8 + 3];
            w[13] = spsr;
        } else if (argument == 13 && (saved[0] & 31u) == 0x17u && WORD(0x113aa7d4u) == saved[7]) {
            /* The native fatal data-abort path has already saved these.
             * The guest handles recoverable data faults before dispatch. */
            w[6] = PN_STAGE_RUNTIME_NATIVE_DATA_ABORT;
            w[8] = WORD(0x113aa7dcu);
            w[9] = WORD(0x113aa7d8u);
            w[11] = saved[5];
            w[12] = WORD(0x113aa7d4u);
            w[13] = spsr;
        }
    } else if (stage == PN_STAGE_RUNTIME_FS_FAILURE) {
        w[7] = 0x5500u | (RECEIPT(1) & 255u);
        w[8] = RECEIPT(16);
        w[9] = RECEIPT(17);
        w[11] = RECEIPT(5);
        w[12] = RECEIPT(6);
    } else if (stage == PN_STAGE_GUEST_WINDOW) {
        w[11] = WORD(0x1153b5f8u);
        w[12] = WORD(0x1153b5fcu);
    } else if (stage >= PN_STAGE_GUEST_SAVES) {
        w[11] = RECEIPT(1);
        w[12] = WORD(0x1153b088u);
    }
    pn_stage_publish(&r);
}

void pn_cx_observe(unsigned stage, const uint32_t* saved, uint32_t spsr, uint32_t caller) {
    if (stage == PN_STAGE_GUEST_WINDOW || stage == PN_STAGE_GUEST_MOUNT_RETURN) {
        uint32_t polls = WORD(0x1153b5fcu);
        if (polls && (stage == PN_STAGE_GUEST_MOUNT_RETURN || RECEIPT(1) == 1))
            pn_cx_mount_line(stage == PN_STAGE_GUEST_WINDOW ? WORD(0x1153b5f8u) : 0, polls);
    }
    record(stage, saved, spsr, caller);
    /* USB0 failed a PMU handshake in board init. Never paint from a CPU abort. */
    if (stage == PN_STAGE_RUNTIME_NATIVE_ERROR && saved[1] == 0x70u && saved[2] == 0x55534230u &&
        (saved[0] & 31u) == 0x13u)
        pn_cx_stop_screen(0x5470u);
    if (stage == PN_STAGE_RUNTIME_FS_FAILURE) {
        /* The terminal path will not return, even if no slot was available. */
        uint32_t code = RECEIPT(5) ? RECEIPT(5) : RECEIPT(6);
        pn_cx_stop_screen(code ? code : 0x5500u);
    }
}

/* The original non-CAS Nest input predates the listener log classifier. */
#define PNG_LOG_SYSTEM_VAARG 0x100cf994
#include "../compat/pn_guest_stream_log.inc"
