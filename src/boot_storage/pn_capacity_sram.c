/* SPDX-License-Identifier: MIT */
#include "pn_capacity_bind.h"
#include "expected_image.h"
#include "expected_capacity.h"
#ifdef PN_DISK_FAMILY
#include "pn_sram_layout.h"
#include "disk_family.h"
#endif
int pn_capacity_bind_runtime(void) {
    uint32_t cpsr,control;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    /* No post-start rebinding path. The decoder calls here with both interrupt
     * inputs excluded, MMU off and DCache off, before executing the new OS. */
    if((cpsr&0xc0u)!=0xc0u||(control&5u))return PNCB_ARGUMENT;
#ifdef PN_DISK_FAMILY
    volatile uint8_t *key=(volatile uint8_t *)(PN_BOOT_CONTEXT_SRAM+PN_DISK_SLOT);
    uint32_t slot=key[0];
    if(!slot||slot>4u||key[1]!=(slot^255u))return PNCB_ARGUMENT;
    key[0]=key[1]=0;
    const uint8_t *selected=pn_disk_id[slot-1];
#else
    const uint8_t *selected=pn_resource_sha;
#endif
    int result=pncb_apply((void *)0x10000000u,pncb_expected_layout.image_bytes,
                          &pncb_expected_layout,selected);
    uint32_t zero=0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");
    return result;
}
