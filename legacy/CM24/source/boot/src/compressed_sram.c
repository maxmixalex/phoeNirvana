/* SPDX-License-Identifier: MIT */
#include "pn_compressed_launch.h"
#ifdef PN_LAUNCH_NEST
#include "pn_nest_handoff.h"
#include "pn_nest_retained.h"
#include "pn_nest_build.h"
_Static_assert(PN_NEST_AUTHORITY_BYTES==528u,"Nest private authority ABI");
_Static_assert(PN_NEST_AUTHORITY_VERSION==PNNEST_HANDOFF_VERSION,"Nest authority capability version");
_Static_assert(!(PN_NEST_AUTHORITY_PHYSICAL&3u)&&!(PN_NEST_AUTHORITY_PRIVATE_VA&3u),"Nest authority alignment");
_Static_assert(PN_NEST_AUTHORITY_PHYSICAL>=PN_NEST_AUTHORITY_PHYSICAL_LO&&
               PN_NEST_AUTHORITY_PHYSICAL<=PN_NEST_AUTHORITY_PHYSICAL_HI-PN_NEST_AUTHORITY_BYTES,
               "Nest authority leaves matched physical capsule pages");
_Static_assert(PN_NEST_AUTHORITY_PHYSICAL_LO>=0x1153c000u&&PN_NEST_AUTHORITY_PHYSICAL_HI<=0x116c0000u,
               "Nest authority leaves existing private capsule prefix");
_Static_assert(PN_NEST_AUTHORITY_PRIVATE_VA>=0x11000000u&&
               PN_NEST_AUTHORITY_PRIVATE_VA<=0x11100000u-PN_NEST_AUTHORITY_BYTES,
               "Nest authority is not in resident-private virtual space");
_Static_assert(PN_NEST_AUTHORITY_EPOCH!=0,"Nest authority needs matched epoch");
_Static_assert(PN_NEST_RETAINED_ADDRESS==PNNEST_RETAINED_ADDRESS&&
               PN_NEST_RETAINED_BYTES==sizeof(struct pnnest_retained),"retained Nest target ABI");
#endif

#ifdef PN_LAUNCH_CM31_SERVICE
#include "cm31_service_handoff.h"
#include "pn_cm31_service_handoff.generated.h"
_Static_assert(PN_BOOT_CONTEXT_BYTES==PNCM31_CONTEXT_BYTES&&
    PN_BOOT_CONTEXT_SRAM+PNCM31_HANDOFF_OFFSET==PN_CM31_SERVICE_HANDOFF_SRAM,
    "CM original power state source differs");
#endif
#include "pn_compressed.h"
#include "pn_watchdog_reset.h"
#include "pn_stage_record.h"
#include <string.h>
#ifdef PN_DECODE_ANIMATION
#include "pn_decoder_animation.h"
#endif
#ifdef PN_POWER_HANDOFF
#include "pn_platform_identity.h"
#include "pn_stage_build.h"
#include "pn_power_handoff.generated.h"
_Static_assert(PN_BOOT_CONTEXT_SRAM + PN_PLATFORM_IDENTITY_OFFSET ==
               PN_CM_POWER_IDENTITY_SRAM, "power identity source differs");
_Static_assert(PN_PLATFORM_IDENTITY_BYTES == PN_CM_POWER_IDENTITY_BYTES,
               "power identity record size differs");
#endif

#if defined(PN_LAUNCH_CM31_SERVICE) && defined(PN_DECODE_ANIMATION)
#include "pn_boot_display_handoff.h"
/* After memmove the old OS has no remaining DRAM clients. A transient
 * 16 KiB first-level table fits between the live decoder LCD and input.
 * Section 118 contains the display, this table, and the boot handoff.
 * It must never be buffered/cached. All I/O is identity mapped NCNB. */
#define CM_DECODE_TABLE 0x11840000u
_Static_assert(PNCP_OUTPUT_END == 0x11800000u &&
    PNDA_DECODER_FRAME + PNDA_FRAME_BYTES <= CM_DECODE_TABLE &&
    CM_DECODE_TABLE + 16384u <= PNCP_INPUT_BASE &&
    (CM_DECODE_TABLE & 16383u)==0, "temporary L1 overlap");
extern int pn_cm_decode_cached(const void *,uint32_t,void *,uint32_t);
#endif
#ifdef PN_WARM
#include "warm_layout.h"
#define EXTRA PW_BYTES
#else
#define EXTRA 0
#endif
extern int pn_runtime_bind(void);
#if defined(PN_CAPACITY_BIND)
extern int pn_capacity_bind_runtime(void);
#endif
extern const unsigned char pn_compressed_final_begin[];
extern const unsigned char pn_compressed_final_end[];
extern uint32_t pn_compressed_icache_enable(void);
extern void pn_compressed_icache_restore(uint32_t control);

static void reset_original(uint32_t control) __attribute__((noreturn));
static void reset_original(uint32_t control) {
    pn_compressed_icache_restore(control);
    pn_watchdog_reset_original();
}

void pn_compressed_sram_main(uint32_t source, uint32_t bytes, uint32_t model) {
    const uint32_t entry_control = pn_compressed_icache_enable();
    pn_stage_note(PN_STAGE_SRAM_ICACHE_ON, source, bytes);
    volatile uint32_t *status = (volatile uint32_t *)PN_SRAM_STATUS;
    status[0] = 0x504e4853u;
    status[1] = 1;
    status[2] = source;
    status[3] = bytes;
    status[4] = model;
    if ((model != 1 && model != 2) || source < 0x10000000u ||
        bytes < PNCP_HEADER_BYTES || bytes >= PNCP_INPUT_END - PNCP_INPUT_BASE - EXTRA ||
        source >= (model == 1 ? 0x14000000u : 0x12000000u) ||
        bytes + EXTRA > (model == 1 ? 0x14000000u : 0x12000000u) - source) {
        status[1] = 0xe001u;
        pn_stage_failure(PN_STAGE_ERROR_SOURCE, source, bytes);
        reset_original(entry_control);
    }
    /* Virtual zero in the old OS is SRAM, not Boot1 ROM. Only inspect the
     * physical ROM service table after the entry stub has disabled the MMU. */
    const uint32_t *context = (const uint32_t *)PN_BOOT_CONTEXT_SRAM;
    uint32_t api = context[0x38u / 4u];
    if (!api || (api & 3u) || api > 0x80000u - 8u * sizeof(uint32_t)) {
        status[1] = 0xe005u;
        pn_stage_failure(PN_STAGE_ERROR_ROM_API_POINTER, api, 0);
        reset_original(entry_control);
    }
    for (unsigned i = 0; i != 8; ++i) {
        uint32_t address = ((const volatile uint32_t *)(uintptr_t)api)[i];
        if (!address || (address & 3u) || address >= 0x80000u) {
            status[1] = 0xe005u;
            pn_stage_failure(PN_STAGE_ERROR_ROM_API_ENTRY, i, address);
            reset_original(entry_control);
        }
    }
    pn_stage_note(PN_STAGE_BOOT_API_VALID, api, 8);
    pn_stage_note(PN_STAGE_INPUT_COPY_BEGIN, source, bytes);
#ifdef PN_CX64_LCD
    if (model == 1u) pnda_move_input(source, bytes+EXTRA);
    else
#elif defined(PN_PAIRED_DECODE) && defined(PN_LAUNCH_CM31_SERVICE) && defined(PN_DECODE_ANIMATION)
    if (model == 2u) pnda_move_input(source, bytes+EXTRA);
    else
#endif
        memmove((void *)PNCP_INPUT_BASE, (const void *)(uintptr_t)source, bytes);
    pn_stage_note(PN_STAGE_INPUT_COPIED, PNCP_INPUT_BASE, bytes);
    const uint32_t *header = (const uint32_t *)PNCP_INPUT_BASE;
    if (header[27] != model) {
        status[1] = 0xe002u;
        pn_stage_failure(PN_STAGE_ERROR_MODEL, header[27], model);
        reset_original(entry_control);
    }
    status[1] = 2;
#ifdef PN_DECODE_ANIMATION
#ifdef PN_CX64_LCD
    if (model != 1u || !pnda_begin()) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING, 0x41444e50u, 0u);
        reset_original(entry_control);
    }
#else
    if(model==2u)(void)pnda_begin();
#endif
#endif
    int result;
#if defined(PN_LAUNCH_CM31_SERVICE) && defined(PN_DECODE_ANIMATION)
    if (model == 2u) {
        volatile uint32_t *table=(volatile uint32_t *)CM_DECODE_TABLE;
        for(uint32_t i=0;i<4096u;i++) table[i]=0;
        for(uint32_t i=0x100u;i<0x120u;i++)
            table[i]=(i<<20)|(i==0x118u ? 0x412u : 0x41eu);
        table[0xa40]=0xa400041eu; /* SRAM code, stack, decoder workspace */
        table[0x900]=0x90000412u; /* timers, retained record, watchdog */
        table[0xc00]=0xc0000412u; /* CLCD */
        result=pn_cm_decode_cached((const void *)PNCP_INPUT_BASE, bytes,
                    (void *)PNCP_OUTPUT_BASE, PNCP_OUTPUT_END - PNCP_OUTPUT_BASE);
    } else
#endif
        result=pncp_decode((const void *)PNCP_INPUT_BASE, bytes,
                    (void *)PNCP_OUTPUT_BASE, PNCP_OUTPUT_END - PNCP_OUTPUT_BASE);
    status[5] = (uint32_t)result;
    if (result) {
        status[1] = 0xe003u;
        pn_stage_failure(PN_STAGE_ERROR_DECODE, (uint32_t)result, 0);
        reset_original(entry_control);
    }
#ifdef PN_WARM
    if (header[4] != 0x171c000u) reset_original(entry_control);
    uint8_t* record=(void*)pw_address(header[4]);
    memcpy(record,(const void*)(PNCP_INPUT_BASE+bytes),PW_BYTES);
    memcpy(record+PW_DATA+PW_CONTEXT,(const void*)PN_BOOT_CONTEXT_SRAM,PN_BOOT_CONTEXT_BYTES);
    *(uint32_t*)0x11542038u=((uint32_t)record+0x9000u)|0xau;
#endif
    pn_stage_note(PN_STAGE_DECODE_VERIFIED, 0, 0);
#ifdef PN_DECODE_ANIMATION
    pnda_progress(PN_STAGE_DECODE_VERIFIED,0u,0u);
#endif
#if defined(PN_CAPACITY_BIND)
    result=pn_capacity_bind_runtime();
    if(result) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING,0x31424350u,(uint32_t)result);
        reset_original(entry_control);
    }
#endif
    if (!pn_runtime_bind()) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING, 0x11536ee0u, 32);
        reset_original(entry_control);
    }
#ifdef PN_POWER_HANDOFF
    /* All output bytes are verified and the native module owns its two pages.
     * Copy the producer record before any modern allocation can reuse the
     * temporary boot context. No original OS service or live heap is called. */
    int captured = ((int (*)(const struct pn_platform_identity *, uint32_t, uint32_t))
        (uintptr_t)PN_CM_POWER_CAPTURE_ADDRESS)(
            (const struct pn_platform_identity *)(uintptr_t)PN_CM_POWER_IDENTITY_SRAM,
            PN_STAGE_BUILD_TAG0, PN_STAGE_BUILD_TAG1);
    if (captured != 1) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING, PN_PLATFORM_IDENTITY_MAGIC,
                         (uint32_t)captured);
        reset_original(entry_control);
    }
#endif
#ifdef PN_LAUNCH_CM31_SERVICE
    /* Verified native pages take ownership of the actual original snapshot
     * before pnda_handoff can reuse any temporary context. A failed identity
     * or snapshot check cannot continue into the new OS. */
    int cm31_captured=((int (*)(const struct pn_platform_identity *,uint32_t,uint32_t))
        (uintptr_t)PN_CM31_SERVICE_CAPTURE_ADDRESS)(
        (const struct pn_platform_identity *)(uintptr_t)PN_CM_POWER_IDENTITY_SRAM,
        PN_STAGE_BUILD_TAG0,PN_STAGE_BUILD_TAG1);
    if(cm31_captured!=1){
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING,PNCM31_HANDOFF_MAGIC,(uint32_t)cm31_captured);
        reset_original(entry_control);
    }
#endif
#ifdef PN_DECODE_ANIMATION
    if(!pnda_handoff()) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING,0x41444e50u,1u);
        reset_original(entry_control);
    }
#endif
    uint32_t stack = header[28], entry = header[29];
    size_t final_bytes = (size_t)(pn_compressed_final_end - pn_compressed_final_begin);
    if (!final_bytes || final_bytes > PN_BOOT_CONTEXT_DRAM - PN_FINAL_TRAMPOLINE) {
        status[1] = 0xe004u;
        pn_stage_failure(PN_STAGE_ERROR_TRAMPOLINE, (uint32_t)final_bytes, 0);
        reset_original(entry_control);
    }
#ifdef PN_LAUNCH_NEST
    /* Payload digest and platform identity have passed. The matched builder
     * pins this zero-initialized private symbol's exact physical translation.
     * Install roots before any guest instruction, never from a later request. */
    if(pnnest_handoff_install_authority((const struct pnnest_handoff *)(PN_BOOT_CONTEXT_SRAM+PN_NEST_CONTEXT_OFFSET),
        PN_NEST_CONTEXT_OFFSET+PN_NEST_CONTEXT_BYTES,0x102dc6b0u,(void *)PN_NEST_AUTHORITY_PHYSICAL,
        PN_NEST_AUTHORITY_BYTES,PN_NEST_AUTHORITY_EPOCH)) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING,PNNEST_HANDOFF_MAGIC,2u);
        reset_original(entry_control);
    }
    if(pnnest_retained_install((struct pnnest_retained *)PN_NEST_RETAINED_ADDRESS,
        PN_NEST_RETAINED_BYTES,(const struct pnnest_handoff *)(PN_BOOT_CONTEXT_SRAM+PN_NEST_CONTEXT_OFFSET),
        PN_NEST_CONTEXT_OFFSET+PN_NEST_CONTEXT_BYTES,0x102dc6b0u,PN_NEST_AUTHORITY_EPOCH)) {
        pn_stage_failure(PN_STAGE_ERROR_RUNTIME_BINDING,PNNEST_RETAINED_MAGIC,3u);
        reset_original(entry_control);
    }
#endif
    pn_compressed_icache_restore(entry_control);
    pn_stage_note(PN_STAGE_ICACHE_RESTORED, entry_control, 0);
    memcpy((void *)PN_FINAL_TRAMPOLINE, pn_compressed_final_begin, final_bytes);
    memcpy((void *)PN_BOOT_CONTEXT_DRAM, (const void *)PN_BOOT_CONTEXT_SRAM,
           PN_BOOT_CONTEXT_BYTES);
    pn_stage_note(PN_STAGE_FINAL_COPY_READY, stack, entry);
    status[1] = 3;
    pn_stage_note(PN_STAGE_TRAMPOLINE_REQUESTED, stack, entry);
    __asm__ volatile("mov r0,#0\n mcr p15,0,r0,c7,c10,4\n"
                     "mcr p15,0,r0,c7,c7,0\n" : : : "r0", "memory");
    ((void (*)(uint32_t, uint32_t))(uintptr_t)PN_FINAL_TRAMPOLINE)(stack, entry);
    __builtin_unreachable();
}
