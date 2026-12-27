/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX_ON_H
#define PHOE_CX_ON_H
#include <stdint.h>

static inline void pn_cx_on_arm(void) {
    /* The CX guest polls ON while running. Its PMU wake mask at +4
     * does not enable the separate ON interrupt feeding VIC source 15.
     * Enable it only for SRAM WFI, after release and stale IRQ clear. */
    *(volatile uint32_t*)0x900b0010u = 1;
}

static inline void pn_cx_on_disarm(void) {
    /* Boot1 has already captured the wake reason. Return to polling
     * before the guest restores the VIC. Leave other PMU IRQs pending. */
    *(volatile uint32_t*)0x900b0010u = 0;
    *(volatile uint32_t*)0x900b0014u = 1;
}

#endif
