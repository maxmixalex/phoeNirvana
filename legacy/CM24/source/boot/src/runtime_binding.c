/* SPDX-License-Identifier: MIT
 * Bind the already verified runtime's private zero block to this exact attempt.
 * No runtime branch or decision depends on this diagnostic state.
 */
#include "pn_stage_record.h"
#include "pn_stage_build.h"
#include "pn_compressed.h"
#include "runtime_record.h"
int pn_runtime_bind(void) {
    const volatile uint32_t *slot = (const volatile uint32_t *)PN_STAGE_RECORD_ADDRESS;
    volatile uint32_t *dest = (volatile uint32_t *)PN_RT_BINDING;
    struct pn_stage_record record;
    for (unsigned n = 0; n < 16; ++n) record.word[n] = slot[n];
    if (!pn_stage_record_matches_build(&record) || record.word[7]) return 0;
    for (unsigned n = 0; n < 8; ++n) if (dest[n]) return 0;
    uint32_t binding[8] = {PN_RT_BIND_MAGIC, PN_RT_BIND_FORMAT,
        PN_STAGE_BUILD_TAG0, PN_STAGE_BUILD_TAG1, record.word[2], PN_RT_MODULE_ABI, 0, 0};
    binding[6] = pncp_crc32(binding,24); binding[7] = (~binding[6]) | 1u;
    uint32_t zero = 0;
    for (unsigned n = 0; n < 7; ++n) dest[n] = binding[n];
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
    dest[7] = binding[7];
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
    for (unsigned n = 0; n < 8; ++n) if (dest[n] != binding[n]) return 0;
    return 1;
}
