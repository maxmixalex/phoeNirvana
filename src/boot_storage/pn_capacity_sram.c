/* SPDX-License-Identifier: MIT */
#include "pn_capacity_bind.h"
#include "expected_image.h"
#include "expected_capacity.h"
int pn_capacity_bind_runtime(void) {
    uint32_t cpsr,control;
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    __asm__ volatile("mrc p15,0,%0,c1,c0,0":"=r"(control));
    /* No post-start rebinding path. The decoder calls here with both interrupt
     * inputs excluded, MMU off and DCache off, before executing the new OS. */
    if((cpsr&0xc0u)!=0xc0u||(control&5u))return PNCB_ARGUMENT;
    int result=pncb_apply((void *)0x10000000u,pncb_expected_layout.image_bytes,
                          &pncb_expected_layout,pn_resource_sha);
    uint32_t zero=0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");
    return result;
}
