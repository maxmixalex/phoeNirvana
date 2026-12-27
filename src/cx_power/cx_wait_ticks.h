/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_WAIT_TICKS_H
#define PN_CX_WAIT_TICKS_H
#include <stdint.h>

#define CX_LCD_TICK (*(volatile uint32_t*)(uintptr_t)0x900d0024u)

static int cx_wait_ticks(uint16_t ticks) {
    uint16_t start = CX_LCD_TICK, prev = start;
    unsigned stalled = 0;
    /* Also bound a counter that oscillates without reaching the deadline. */
    for (unsigned left = 8192u + 1024u * ticks; left; --left) {
        uint16_t now = CX_LCD_TICK;
        if ((uint16_t)(start - now) >= ticks)
            return 0;
        if (now != prev)
            stalled = 0;
        else if (++stalled == 8192)
            return -50;
        prev = now;
    }
    return -50;
}

#endif
