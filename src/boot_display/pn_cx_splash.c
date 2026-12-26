/* SPDX-License-Identifier: MIT
 * Run only after the stock guest has registered its own display and relayed
 * the first storage request. Do not change LCD ownership, stride or timing.
 */
#include "pn_boot_animation.h"
#include "pn_boot_logo.h"
#include "pn_legacy_lcd_context.h"
extern const volatile uint32_t pnbr_cm24[];
#define REG(address) (*(const volatile uint32_t*)(uintptr_t)(address))

struct progress {
    uint32_t frame, tick, stage, buffer;
};
static struct progress progress;

static void clean(uintptr_t start, unsigned bytes) {
    for (uintptr_t p = start & ~31u; p < start + bytes; p += 32)
        __asm__ volatile("mcr p15,0,%0,c7,c10,1" ::"r"(p) : "memory");
}

__attribute__((section(".start"))) void pnna_tick(void) {
    if (progress.stage == PNBA_STAGE_HOME || pnbr_cm24[0] != 0x52424e50u)
        return;
    unsigned stage = pnba_native_stage(pnbr_cm24[1]);
    if (!stage || stage < progress.stage)
        return;
    /* The first real UI transfer replaces the entire startup plate. */
    if (stage == PNBA_STAGE_HOME) {
        progress.stage = stage;
        return;
    }
    unsigned now = REG(0x900d0024u) & 65535u;
    if (progress.stage == stage && ((progress.tick - now) & 65535u) < PNBA_FRAME_TICKS)
        return;
    uint32_t old, tmp;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(old), "=&r"(tmp)::"memory");
    const volatile uint32_t* lcd = (const volatile uint32_t*)0xc0000000u;
    uint32_t fb = lcd[4], ctl = lcd[6], stride = pn_lcd_stride(lcd[0], lcd[1], lcd[2]);
    if ((ctl & 0xebfu) == 0x82du && stride && !(fb & 3u) && fb >= 0x11700000u &&
        fb <= 0x14000000u - PNBA_WIDTH * PNBA_HEIGHT * 2u) {
        volatile uint16_t* dst = (void*)(uintptr_t)fb;
        int redraw = progress.stage != stage || progress.buffer != fb;
        if (redraw) {
            progress.stage = stage;
            progress.buffer = fb;
            progress.tick = now;
            pnba_logo(dst, stride);
            pnba_caption(dst, stride, stage);
        }
        pnba_advance(&progress.tick, &progress.frame, now);
        pnba_pulse(dst, stride, (ctl & 256u) ? PNBA_RGB565 : PNBA_BGR565, progress.frame);
        unsigned first = redraw ? PNBA_LOGO_Y : PNBA_BAR_Y;
        unsigned end = redraw ? PNBA_TEXT_Y + PNBA_TEXT_HEIGHT : PNBA_BAR_Y + PNBA_BAR_HEIGHT;
        if (pnba_columns(stride)) {
            for (unsigned x = 0; x < PNBA_WIDTH; x++)
                clean(fb + 2 * (stride * x + first), 2 * (end - first));
        } else
            clean(fb + 2 * stride * first, 2 * stride * (end - first));
        __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0) : "memory");
    }
    __asm__ volatile("msr cpsr_c,%0" ::"r"(old) : "memory");
}
