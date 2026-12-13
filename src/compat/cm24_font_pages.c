/* SPDX-License-Identifier: MIT
 * Independent original-byte pages. No decoded pointer escapes a read operation.
 * Code and streams are installed before OS entry; decoding needs no native heap.
 * The installer must still close every consumer before registering the pools.
 */
#include <stdint.h>
#include "cm24_font_bank.h"
struct pool_entry { uint32_t address,bytes; };
#include "font-pages.inc"
#ifndef PNV_STARTUP_ENABLE
#define PNV_STARTUP_ENABLE 0
#endif
#ifndef PNV_BOOT_DISPLAY_STATE
#define PNV_BOOT_DISPLAY_STATE 0
#endif
#if PNV_BOOT_DISPLAY_STATE
#include "../boot_display/pn_boot_display_handoff.h"
#if !PNV_STARTUP_ENABLE
#error "Boot frame reuse requires the accepted native supplemental allocator"
#endif
#endif

uint32_t pnv_stats[32];
uint32_t pnv_tags[32];

static uint32_t lock(void) {
    uint32_t saved,masked;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(saved),"=&r"(masked) :: "memory","cc");
    return saved;
}
static void unlock(uint32_t saved) {
    __asm__ volatile("msr cpsr_c,%0" :: "r"(saved) : "memory","cc");
}

/* Fixed immutable bitmap identities distinguish old-font source reads from new
 * application buffers allocated at exactly the same physical/virtual address. */
int pnv_is_font_bitmap(uint32_t bitmap) {
    unsigned low=0,high=75;
    while (low<high) {
        unsigned middle=low+(high-low)/2u;
        uint32_t value=pnv_font_bitmaps[middle];
        if (value==bitmap) return 1;
        if (value<bitmap) low=middle+1u; else high=middle;
    }
    return 0;
}

/* Caller holds IRQ+FIQ exclusion. Each miss decodes exactly one 4096-byte block.
 * No OS service, callback, allocator, yield or published borrowed pointer occurs
 * in this critical section. Malformed streams are rejected by the decoder.
 */
static uint8_t byte_locked(uint32_t address) {
    if (address<PNV_MAP_START || address>=PNV_MAP_END)
        return *(const uint8_t *)(uintptr_t)address;
    uint32_t index=(address-PNV_MAP_START)>>12,source=pnv_page_map[index];
    if (!source) return *(const uint8_t *)(uintptr_t)address;
    uint32_t tag=index+1u,first=(index&7u)*4u,slot=first;
    for (uint32_t i=first;i<first+4u;++i)
        if (pnv_tags[i]==tag) { slot=i; ++pnv_stats[0]; goto found; }
    slot=first+(pnv_stats[16u+(index&7u)]++&3u);
    pnv_tags[slot]=0;
    uint32_t length=*(const uint16_t *)(uintptr_t)source;
    if (pnfb_decode_lz4((const uint8_t *)(uintptr_t)(source+2u),length,
            (uint8_t *)(uintptr_t)(PNV_CACHE+4096u*slot),4096u)) {
        ++pnv_stats[2]; return 0;
    }
    pnv_tags[slot]=tag; ++pnv_stats[1];
found:
    return *(const uint8_t *)(uintptr_t)(PNV_CACHE+4096u*slot+(address&4095u));
}

/* identity=0 is the component's statically established built-in lookup. Native
 * metric wrappers pass the actual r3 font's bitmap. Special identities resolve
 * the native blit source/current font inside the same IRQ/FIQ critical section;
 * all other identities are bitmap pointers, never address-range guesses.
 */
uint32_t pnv_read(uint32_t address,uint32_t bytes,uint32_t identity) {
    uint32_t saved=lock(),result=0;
    if (!bytes || bytes>4u || address>0xffffffffu-(bytes-1u)) {
        ++pnv_stats[2];unlock(saved);return 0;
    }
    if (identity==0xffffffffu) identity=*(const uint32_t *)0x1149a8f0u;
    else if (identity==0xfffffffeu) {
        uint32_t font=*(const uint32_t *)0x1149321cu;
        identity=font+*(const uint32_t *)(uintptr_t)(font+0x8cu);
    }
    if (identity && !pnv_is_font_bitmap(identity)) {
        if (bytes==4u) result=*(const uint32_t *)(uintptr_t)address;
        else if (bytes==2u) result=*(const uint16_t *)(uintptr_t)address;
        else for (uint32_t i=0;i<bytes;++i)
            result|=(uint32_t)*(const uint8_t *)(uintptr_t)(address+i)<<(8u*i);
        ++pnv_stats[3];
    } else {
        for (uint32_t i=0;i<bytes;++i) result|=(uint32_t)byte_locked(address+i)<<(8u*i);
    }
    unlock(saved);return result;
}

void pnv_copy(uint32_t address,uint32_t count,uint8_t *output) {
    for (uint32_t i=0;i<count;++i) output[i]=(uint8_t)pnv_read(address+i,1u,0u);
}

#define CREATE ((int(*)(void*,const char*,void*,uint32_t,uint32_t,uint32_t))0x103a92b8u)
#define ALLOCATE ((int(*)(void*,void**,uint32_t,uint32_t))0x103a9404u)

#if PNV_BOOT_DISPLAY_STATE
/* The builder binds the exact display module and this immutable ABI record.
 * Descriptor/receipt live in the existing font module, never in the donated
 * extent. Native free keeps its ordinary allocation-header owner lookup. */
const uint32_t pnv_boot_binding[5]={0x3142504eu,PNV_BOOT_DISPLAY_STATE,
    PNDA_NATIVE_FRAME,PNDA_FRAME_BYTES,sizeof(struct pnda_native_state)};
struct pnv_boot_pool_receipt {
    uint32_t phase,create_calls;
    int32_t create_status;
    uint32_t allocations;
};
struct pnv_boot_pool_receipt pnv_boot_pool;
uint32_t pnv_boot_control[17];
static const char pnv_boot_name[8]="PNBOOT";
enum { PNV_BOOT_COLD=0,PNV_BOOT_CREATING=1,PNV_BOOT_READY=2,PNV_BOOT_FAILED=3 };

static void pnv_offer_boot_frame(void *original,uint32_t suspend) {
    if(pnv_boot_pool.phase || pnv_stats[4]!=74u || suspend ||
       (uint32_t)(uintptr_t)original!=0x11482568u)return;
    uint32_t saved=lock(),claimed=0;
    uint32_t thread=*(const volatile uint32_t *)0x1149a060u;
    const volatile struct pnda_native_state *display=
        (const volatile struct pnda_native_state *)(uintptr_t)PNV_BOOT_DISPLAY_STATE;
    /* The owner can clear this extent only after stopping its scanout. Wait
     * for its terminal RELEASED phase as well as the cleared marker, so no
     * boot-display operation remains live when the native pool is created.
     * It never takes or clears the extent again after RELEASED. In particular,
     * do not call the native allocator from the display's IRQ-off release.
     * Reentry while CREATE runs continues through the existing allocator. */
    if(!pnv_boot_pool.phase && !(saved&0xc0u) &&
       ((saved&31u)==0x13u || (saved&31u)==0x1fu) &&
       !(thread&3u) && thread>=0x10000000u && thread<=0x12000000u-60u &&
       !*(const volatile uint32_t *)(uintptr_t)(thread+56u) &&
       *(const uint32_t *)0x11330390u==(uint32_t)(uintptr_t)original &&
       ((const uint32_t *)original)[5]==0x44594e41u &&
       ((const uint32_t *)original)[6]==0x454d5350u &&
       ((const uint32_t *)original)[7]==0x0000004du &&
       *(const uint32_t *)0x11486a5cu && *(const uint32_t *)0x11486a68u &&
       display->temporary_cleared==1u && display->phase==PNDA_RELEASED && !display->frame) {
        pnv_boot_pool.phase=PNV_BOOT_CREATING;
        pnv_boot_pool.create_calls++;claimed=1u;
    }
    unlock(saved);
    if(claimed) {
        int status=CREATE(pnv_boot_control,pnv_boot_name,
            (void *)(uintptr_t)PNDA_NATIVE_FRAME,PNDA_FRAME_BYTES,16u,6u);
        saved=lock();pnv_boot_pool.create_status=status;
        pnv_boot_pool.phase=status?PNV_BOOT_FAILED:PNV_BOOT_READY;unlock(saved);
    }
}
static int pnv_allocate_boot(void **out,uint32_t bytes) {
    if(pnv_boot_pool.phase!=PNV_BOOT_READY || bytes>PNDA_FRAME_BYTES-40u)return -32;
    int status=ALLOCATE(pnv_boot_control,out,bytes,0u);
    if(!status)pnv_boot_pool.allocations++;
    return status;
}
#endif

/* Component entry until whole-image cold initialization is accepted. No pool
 * descriptor is heap-allocated; a partial creation is not advertised as ready. */
int pnv_create(void) {
    if (pnv_stats[4]) return -1;
    for (unsigned i=0;i<74;++i) {
        int status=CREATE((void *)(uintptr_t)(PNV_CONTROLS+i*68u),pnv_names[i],
            (void *)(uintptr_t)pnv_pools[i].address,pnv_pools[i].bytes,16u,6u);
        if (status) return status;
        ++pnv_stats[4];
    }
    return 0;
}

/* Only original malloc's PSMEM dynamic-pool call is eligible; the native setter
 * can select another pool after initialization. Preserve that pool's allocation
 * domain and failure semantics, without trying our pools or changing counters.
 * Fixed partitions and native free's owner lookup are retained. Try the smallest suitable pool first
 * for <=64KiB requests, preserving the original pool's contiguous large blocks.
 * Native allocation provides its own protection. Retry only NU_NO_MEMORY.
 */
static int pnv_supplemental_allocate(void **out,uint32_t bytes) {
    int status=-32;
#if PNV_BOOT_DISPLAY_STATE
    unsigned boot_tried=0;
#endif
    for (unsigned j=0;j<74;++j) {
        unsigned i=pnv_pool_order[j];
#if PNV_BOOT_DISPLAY_STATE
        /* Keep the established smallest-suitable-pool ordering. */
        if(!boot_tried && pnv_pools[i].bytes>=PNDA_FRAME_BYTES) {
            boot_tried=1;status=pnv_allocate_boot(out,bytes);
            if(!status){++pnv_stats[5];return 0;}
            if(status!=-32){++pnv_stats[7];return status;}
        }
#endif
        if (bytes>pnv_pools[i].bytes-40u) continue;
        status=ALLOCATE((void *)(uintptr_t)(PNV_CONTROLS+i*68u),out,bytes,0u);
        if (!status) { ++pnv_stats[5]; return 0; }
        if (status!=-32) { ++pnv_stats[7]; return status; }
    }
#if PNV_BOOT_DISPLAY_STATE
    if(!boot_tried) {
        status=pnv_allocate_boot(out,bytes);
        if(!status)++pnv_stats[5];
        else if(status!=-32)++pnv_stats[7];
    }
#endif
    return status;
}
int pnv_allocate(void *original,void **out,uint32_t bytes,uint32_t suspend) {
    int status;
    if ((uint32_t)(uintptr_t)original!=0x11482568u ||
        !bytes || suspend || pnv_stats[4]!=74u)
        return ALLOCATE(original,out,bytes,suspend);
    if(bytes<=65536u) {
        status=pnv_supplemental_allocate(out,bytes);
        if(status!=-32)return status;
    }
    status=ALLOCATE(original,out,bytes,0u);
    if(!status){++pnv_stats[6];return 0;}
    if(status!=-32 || bytes<=65536u)return status;
    return pnv_supplemental_allocate(out,bytes);
}

/* An ordinary dynamic malloc is eligible only after successful PSMEM creation
 * has published its exact native descriptor through the default-pool setter.
 * Raw/early boot uses SYSMEM and is forwarded without our initialization.
 * The call occurs before that allocator acquires its own protection. DMC create calls
 * stack checking, native protection and list insertion; it never calls malloc.
 * Only the state claim is IRQ/FIQ excluded. Native pool creation runs with the
 * caller's original interrupt state. Reentry/another task uses the original
 * allocator until all descriptors are linked, and never waits on our state.
 */
int pnv_malloc(void *original,void **out,uint32_t bytes,uint32_t suspend) {
#if PNV_STARTUP_ENABLE
    if (pnv_stats[4]!=74u && original && !suspend) {
        uint32_t saved=lock(),claimed=0;
        if (!pnv_stats[8] && !pnv_stats[4] &&
            (uint32_t)(uintptr_t)original==0x11482568u &&
            *(const uint32_t *)0x11330390u==(uint32_t)(uintptr_t)original &&
            ((const uint32_t *)original)[5]==0x44594e41u &&
            ((const uint32_t *)original)[6]==0x454d5350u &&
            ((const uint32_t *)original)[7]==0x0000004du &&
            *(const uint32_t *)0x11486a5cu && *(const uint32_t *)0x11486a68u) {
            pnv_stats[8]=1u;claimed=1u;
        }
        unlock(saved);
        if (claimed) {
            int status=pnv_create();
            saved=lock();pnv_stats[9]=(uint32_t)status;
            pnv_stats[8]=status?3u:2u;unlock(saved);
        }
    }
#endif
#if PNV_BOOT_DISPLAY_STATE
    if(bytes)pnv_offer_boot_frame(original,suspend);
#endif
    return pnv_allocate(original,out,bytes,suspend);
}
