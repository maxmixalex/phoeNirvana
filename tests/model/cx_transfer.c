/* SPDX-License-Identifier: MIT
 * Model-only pair: host GUI task and independent SRAM stage. Leave all
 * stock VFS and quiesce decisions to the existing native CM/CX path. */
#include <stdint.h>
#include "pn_compressed_launch.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"
#include <string.h>
#define INPUT 0x12500000u
#define BYTES 0x01700000u
#define TOP 0x14000000u
#define RESULT ((volatile uint32_t*)0x13c10000u)
#define R(a) (*(volatile uint32_t*)(a))

void pn_stage_note(uint32_t stage, uint32_t a, uint32_t b) {
    RESULT[0] = stage;
    RESULT[1] = a;
    RESULT[2] = b;
}
void pn_stage_failure(uint32_t error, uint32_t a, uint32_t b) {
    RESULT[3] = error;
    RESULT[4] = a;
    RESULT[5] = b;
}

#ifdef PN_MODEL_IN_SRAM
extern const unsigned char pn_compressed_final_begin[], pn_compressed_final_end[];

/* CM SRAM entry has already retired the host stack, cleaned the caches
 * and switched to physical addresses before reaching this function. */
__attribute__((noreturn)) void pn_compressed_sram_main(uint32_t source, uint32_t bytes,
                                                       uint32_t model) {
    uint32_t trampoline = (uint32_t)(pn_compressed_final_end - pn_compressed_final_begin);
    if (source != INPUT || bytes != BYTES || model != 1 || !trampoline ||
        trampoline > PN_BOOT_CONTEXT_DRAM - PN_FINAL_TRAMPOLINE)
        pn_watchdog_reset_original();
    memcpy((void*)0x10000000, (const void*)source, bytes);
    memcpy((void*)PN_FINAL_TRAMPOLINE, pn_compressed_final_begin, trampoline);
    memcpy((void*)PN_BOOT_CONTEXT_DRAM, (const void*)PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES);
    pn_stage_note(PN_STAGE_FINAL_COPY_READY, TOP, 0x10000000);
    __asm__ volatile("mov r0,#0\n mcr p15,0,r0,c7,c10,4\n mcr p15,0,r0,c7,c7,0\n"
                     :
                     :
                     : "r0", "memory");
    ((void (*)(uint32_t, uint32_t))(uintptr_t)PN_FINAL_TRAMPOLINE)(TOP, 0x10000000);
    __builtin_unreachable();
}
#else
#include "cx_disk_link.h"
#include "pn_cx_storage.h"
#include "pn_cx_record.h"
#include "selection.h"
#include "transfer.h"
#define LIVE ((struct pnl_live_context*)0x13c11000u)
#define DIAG ((struct pn_quiesce_diagnostic*)0x13c12000u)

void __attribute__((section(".entry"))) start(void) {
    const struct pn_compressed_handoff handoff = {INPUT,      BYTES, 0x13c20000u,
                                                  SRAM_BYTES, 1,     0x13c30000u};
    uint32_t sectors = 0;
    RESULT[6] = R(0xc0000010u);
    RESULT[7] = R(0xc0000018u);
    int32_t rc =
        pnl_cx_detach(LIVE, (uint8_t*)(INPUT + 0x1540000u), pn_cx_layout.bytes, &pn_cx_layout,
                      SELECTED_LAUNCHER, SELECTED_NAME, (uint8_t*)0x13c13000u, &sectors);
    RESULT[8] = (uint32_t)rc;
    RESULT[9] = sectors;
    if (rc)
        return;
    if (sectors != GATE_SECTORS ||
        pn_cx_record((uint8_t*)handoff.boot_context, (uint8_t*)handoff.source)) {
        RESULT[10] = 1;
        pnl_live_restore(LIVE);
        return;
    }
    rc = pn_compressed_enter(&handoff, DIAG);
    RESULT[11] = (uint32_t)rc;
    pnl_live_restore(LIVE);
}
#endif
