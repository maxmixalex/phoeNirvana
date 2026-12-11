/* CX experiment: uncertain failures stop; hardware reset is unqualified. */
#ifndef PN_WATCHDOG_RESET_H
#define PN_WATCHDOG_RESET_H
#include <stdint.h>
static inline void pn_watchdog_enable_clock(void) {
    uint32_t zero=0;
    volatile uint32_t *gate=(volatile uint32_t *)0x900b0018u;
    *gate &= ~0x2000u;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4"::"r"(zero):"memory");
}
static inline __attribute__((noreturn)) void pn_watchdog_reset_original(void) {
    uint32_t masked;
    __asm__ volatile("mrs %0,cpsr\norr %0,%0,#0xc0\nmsr cpsr_c,%0"
                     :"=&r"(masked)::"memory","cc");
    for(;;)__asm__ volatile("nop");
}
#endif
