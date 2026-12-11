/* SPDX-License-Identifier: MIT
 * Legacy family-101 failure recovery. The watchdog APB clock can be gated by
 * the original OS. Enable the watchdog fallback if the ASIC reset request
 * does not immediately reset the machine.
 */
#ifndef PN_WATCHDOG_RESET_H
#define PN_WATCHDOG_RESET_H
#include <stdint.h>

static inline void pn_watchdog_enable_clock(void) {
    uint32_t zero = 0;
    /* Native legacy WDT startup opens PMU function 13 before WDT accesses.
     * Preserve all other gates and complete the bus write before unlocking. */
    volatile uint32_t *gate = (volatile uint32_t *)0x900b0018u;
    *gate = *gate & ~0x2000u;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
}

static inline __attribute__((noreturn)) void pn_watchdog_reset_original(void) {
    uint32_t masked, zero = 0;
    __asm__ volatile("mrs %0,cpsr\norr %0,%0,#0xc0\nmsr cpsr_c,%0"
                     : "=&r"(masked) : : "memory", "cc");
    pn_watchdog_enable_clock();
    *(volatile uint32_t *)0x900a0008u = 2u;
    *(volatile uint32_t *)0x90060c00u = 0x1acce551u;
    *(volatile uint32_t *)0x90060000u = 0x1000u;
    *(volatile uint32_t *)0x90060008u = 3u;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(zero) : "memory");
    for (;;) __asm__ volatile("nop");
}
#endif
