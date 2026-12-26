/* SPDX-License-Identifier: MIT
 * The ARM926 host has moved to SRAM. No access to stock I/O from this point.
 */
#include <stdint.h>
#include <string.h>
#include "pn_compressed_launch.h"
#include "pn_cx_flat.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"
extern const unsigned char pn_compressed_final_begin[], pn_compressed_final_end[];

__attribute__((noreturn)) void pn_compressed_sram_main(uint32_t source, uint32_t bytes,
                                                       uint32_t model) {
    uint32_t n = (uint32_t)(pn_compressed_final_end - pn_compressed_final_begin);
    if (!cx_input(source, bytes) || model != 1 || !n ||
        n > PN_BOOT_CONTEXT_DRAM - PN_FINAL_TRAMPOLINE)
        pn_watchdog_reset_original();
    memcpy((void*)CX_RAM, (const void*)source, bytes);
    memcpy((void*)PN_FINAL_TRAMPOLINE, pn_compressed_final_begin, n);
    memcpy((void*)PN_BOOT_CONTEXT_DRAM, (const void*)PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES);
    pn_stage_note(PN_STAGE_FINAL_COPY_READY, CX_TOP, CX_RAM);
    __asm__ volatile("mov r0,#0\n mcr p15,0,r0,c7,c10,4\n mcr p15,0,r0,c7,c7,0\n" ::
                         : "r0", "memory");
    ((void (*)(uint32_t, uint32_t))(uintptr_t)PN_FINAL_TRAMPOLINE)(CX_TOP, CX_RAM);
    __builtin_unreachable();
}
