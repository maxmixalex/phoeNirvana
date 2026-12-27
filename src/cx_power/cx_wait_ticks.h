/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_WAIT_TICKS_H
#define PN_CX_WAIT_TICKS_H
#include <stdint.h>

#define CX_LCD_TICK (*(volatile uint32_t*)(uintptr_t)0x900d0024u)

static int cx_wait_ticks(unsigned ticks) {
    /* At wake the timer may still expose its pre-reload count. Use the
     * first transition as a baseline, never as elapsed panel time. */
    uint32_t prev = CX_LCD_TICK, start = 0x10000;
    unsigned stalled = 0;
    /* Also bound a counter that oscillates without reaching the deadline. */
    for (unsigned left = 8192u + 1024u * ticks; left; --left) {
        uint32_t now = CX_LCD_TICK;
        if (now == prev) {
            if (++stalled == 8192)
                return -50;
            continue;
        }
        if (start == 0x10000)
            start = (uint16_t)now;
        else if ((uint16_t)(start - now) >= ticks)
            return 0;
        stalled = 0;
        prev = now;
    }
    return -50;
}

#endif
