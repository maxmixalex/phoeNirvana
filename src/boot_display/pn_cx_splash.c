/* SPDX-License-Identifier: MIT
 * Require an active guest display. Do not change LCD ownership, stride
 * or timing.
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

static void publish(uint32_t fb, uint32_t stride, unsigned first, unsigned end) {
    if (pnba_columns(stride)) {
        for (unsigned x = 0; x < PNBA_WIDTH; x++)
            clean(fb + 2 * (stride * x + first), 2 * (end - first));
    } else
        clean(fb + 2 * stride * first, 2 * stride * (end - first));
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0) : "memory");
}

static int active(uint32_t fb, uint32_t ctl, uint32_t stride) {
    return (ctl & 0xebfu) == 0x82du && stride && !(fb & 3u) && fb >= 0x11700000u &&
           fb <= 0x14000000u - PNBA_WIDTH * PNBA_HEIGHT * 2u;
}

/* Only touch an already active guest display with interrupts masked. */
static void status_line(uint32_t error, uint32_t count, uint32_t polls) {
    const volatile uint32_t* lcd = (const volatile uint32_t*)0xc0000000u;
    uint32_t fb = lcd[4], ctl = lcd[6], stride = pn_lcd_stride(lcd[0], lcd[1], lcd[2]);
    if (!active(fb, ctl, stride))
        return;
    struct pnba_state plate;
    plate.pixels = (void*)(uintptr_t)fb;
    plate.stride = stride;
    plate.owner = PNBA_OWNER_RUNTIME;
    plate.format = ctl & 256u ? PNBA_RGB565 : PNBA_BGR565;
    plate.active = 1;
    plate.updates = 0;
#ifdef PN_CX_RETAINED
    if (polls) {
        pnba_mount_line(&plate, count, polls);
        publish(fb, stride, 154, 161);
        return;
    }
#else
    (void)count;
    (void)polls;
#endif
    if (pnba_error(&plate, PNBA_OWNER_RUNTIME, error))
        publish(fb, stride, PNBA_BAR_Y, 170u);
}

void pn_cx_stop_screen(uint32_t error) {
    status_line(error, 0, 0);
}
#ifdef PN_CX_RETAINED
void pn_cx_mount_line(uint32_t count, uint32_t polls) {
    status_line(0, count, polls);
}
#endif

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
    if (active(fb, ctl, stride)) {
        volatile uint16_t* dst = (void*)(uintptr_t)fb;
        int redraw = progress.stage != stage || progress.buffer != fb;
        if (redraw) {
            progress.stage = stage;
            progress.buffer = fb;
            progress.tick = now;
            pnba_logo(dst, stride);
#ifdef PN_BOOT_FONT_HEADER
            pnba_caption(dst, stride, stage);
#endif
        }
        pnba_advance(&progress.tick, &progress.frame, now);
        pnba_pulse(dst, stride, (ctl & 256u) ? PNBA_RGB565 : PNBA_BGR565, progress.frame);
        unsigned first = redraw ? PNBA_LOGO_Y : PNBA_BAR_Y;
        unsigned end = redraw ? PNBA_TEXT_Y + PNBA_TEXT_HEIGHT : PNBA_BAR_Y + PNBA_BAR_HEIGHT;
        publish(fb, stride, first, end);
    }
    __asm__ volatile("msr cpsr_c,%0" ::"r"(old) : "memory");
}
