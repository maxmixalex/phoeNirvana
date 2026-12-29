/* SPDX-License-Identifier: MIT
 * First-generation CX display owner for CX II guests.
 * Keep the model's inherited PL111 timing, scanout and power state. The
 * guest display supervisor owns the RGB565 row buffer and VCOMP sequence.
 */
/* Share the cache check across the two fixed-size PL111 entry slots. */
static int pn_cx_cached(unsigned fb) __attribute__((noinline));
#include "pn_cx_surface.h"
#include "../cx_power/cx_wait_ticks.h"
#ifdef PN_CX_BOOT_PLATE
#include "../cx_power/cx_light_sync.h"
#endif
#include "../native_app/pn_ndless_resource.h"
#include "pn_boot_animation.h"
#include "pn_cx_scanout.h"

#define ENTRY(name) __attribute__((section(".cx." name), used, noinline))
#define LCD ((volatile uint32_t*)0xc0000000u)
enum { WIDTH = 320, HEIGHT = 240, BPP = 16 };

ENTRY("probe") int pn_cx_lcd_probe(void) {
    volatile uint32_t* lcd = LCD;
    return pncx_stride(lcd) != 0 && (lcd[6] & 0xebfu) == 0x82du;
}

/* CX 4.5.0.1180 uses the PL111 power / enable sequence at 10024258
 * and 10024778. Save the live geometry and colour routing rather than
 * assuming a particular panel. No SSP or GPIO transaction is needed:
 * we leave the external panel in its existing mode. */
static struct {
    uint32_t timing[6], control, mask, bus;
    uint32_t cursor[6], tiles[256];
} sleeping __attribute__((section(".suspend")));
enum { LCD_POWER = 0x800u, LCD_ENABLE = 1u, CURSOR = 0xc00 / 4, TILE = 0x800 / 4 };
#define ASIC_BUS (*(volatile uint32_t*)0x900a0004u)

static __attribute__((noinline)) int pause_lcd(void) {
    if (sleeping.control)
        return 0;
    if (!pn_cx_lcd_probe())
        return -15;
    if (cx_wait_ticks(492)) /* 15 ms */
        return -50;
    uint32_t control = LCD[6], mask = LCD[7];
    LCD[7] = 0;
    LCD[6] = control & ~LCD_POWER;
    if (cx_wait_ticks(3277)) { /* 100 ms */
        LCD[6] = control;
        LCD[7] = mask;
        return -50;
    }
    LCD[6] = control & ~(LCD_POWER | LCD_ENABLE);
    for (unsigned i = 0; i < 6; i++) {
        sleeping.timing[i] = LCD[i];
        sleeping.cursor[i] = LCD[CURSOR + i];
    }
    for (unsigned i = 0; i < 256; i++)
        sleeping.tiles[i] = LCD[TILE + i];
    sleeping.mask = mask;
    sleeping.bus = ASIC_BUS & 0x2005u;
    sleeping.control = control;
    return 0;
}

static __attribute__((noinline)) int resume_lcd(void) {
    uint32_t control = sleeping.control;
    if (!control)
        return 0;
    /* The CX 4.5 colour selector (10024b50) uses a write-enable pulse.
     * Restore just the captured colour mode, preserving unrelated bits. */
    uint32_t old = pnba_lock();
    uint32_t bus = ASIC_BUS;
    if ((bus & 0x2005u) != sleeping.bus) {
        ASIC_BUS = bus | 0x8000u | sleeping.bus;
        ASIC_BUS = (ASIC_BUS & ~0xa005u) | sleeping.bus;
        __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0u) : "memory");
    }
    pnba_unlock(old);
    LCD[7] = 0;
    LCD[6] = 0;
    for (unsigned i = 0; i < 6; i++)
        LCD[i] = sleeping.timing[i];
    LCD[CURSOR] = 0;
    for (unsigned i = 1; i < 6; i++)
        LCD[CURSOR + i] = sleeping.cursor[i];
    for (unsigned i = 0; i < 256; i++)
        LCD[TILE + i] = sleeping.tiles[i];
    LCD[CURSOR] = sleeping.cursor[0];
    int result = cx_wait_ticks(328); /* 10 ms */
    LCD[6] = control & ~LCD_POWER;
    if (!result)
        result = cx_wait_ticks(33); /* 1 ms */
    LCD[6] = control;
    LCD[10] = 8u; /* clear the old VCOMP before enabling the next frame */
    LCD[7] = sleeping.mask;
#ifdef PN_CX_BOOT_PLATE
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0u) : "memory");
    pn_cx_backlight_ready();
#endif
    sleeping.control = 0;
    return result;
}

/* An initial attach already has a live launcher frame. Only restore
 * after an actual Off request. Repeated requests are idempotent. */
ENTRY("control")
void pn_cx_lcd_control(const uint32_t* device, uint32_t* request) {
    const uint32_t* descriptor = (const uint32_t*)(uintptr_t)device[7];
    uint32_t* panel = (uint32_t*)(uintptr_t)descriptor[19];
    if (!panel) {
        request[2] = (uint32_t)-15;
        return;
    }
    request[2] = 0;
    switch (request[0]) {
    case 1:
    case 101:
    case 1001:
        request[2] = (uint32_t)resume_lcd();
        panel[0] = 1;
        break;
    case 7:
    case 100:
    case 1007:
        if (panel[0])
            request[2] = (uint32_t)pause_lcd();
        if (!request[2])
            panel[0] = 0;
        break;
    case 1002:
        request[3] = panel[0];
        break;
    case 1003:
        request[3] = HEIGHT;
        break;
    case 1004:
        request[3] = WIDTH;
        break;
    case 1005:
        request[3] = LCD[4];
        break;
    case 1006: {
        uint32_t* geometry = (uint32_t*)(uintptr_t)request[9];
        if (!geometry) {
            request[2] = (uint32_t)-15;
            break;
        }
        geometry[0] = HEIGHT;
        geometry[1] = WIDTH;
        geometry[2] = BPP;
        break;
    }
    case 1008:
        request[3] = panel[5] & 0xffu;
        break;
    default:
        request[2] = (uint32_t)-6;
    }
}

#ifdef PN_CX_BOOT_PLATE
/* HOME is the last caption, END is the irreversible handoff. Only inspect
 * startup transfers. Later black application frames belong to the OS. */
#define STAGE (*(volatile uint32_t*)0x116ca3c8u)
#define FRAME (*(volatile uint32_t*)0x116ca3ccu)
/* Bind the service and its self pointer to one linker symbol. A compiled
 * address can otherwise survive as arithmetic on an unrelated constant. */
extern const volatile uint32_t pn_display_task[];
extern volatile uint32_t pn_display_panel[];
extern void pn_display_timer(uint32_t id);
extern void pn_display_request(void);
extern void pn_display_copy(void*, const void*, uint32_t);
extern void pn_display_spi(void);
#define FRAME_BYTES (WIDTH * HEIGHT * 2u)
extern void pnna_tick(void);

/* The second physical page exists only if the guest allocator ceded it
 * at startup. LCDUPBASE is the programmed address, not a scan position.
 * A fresh LNBU after publication makes the previous page writable. */
#define PAIR ((volatile uint32_t*)PN_CX_FLIP)
#define NEXT_BASE 4u

/* The paired guest originally asks for one VCOMP every ten OS ticks.
 * Five-tick probes are enabled only during a short burst of changes.
 * Keep the system clock and all non-display timers untouched. */
extern int pn_cx_different(volatile uint16_t*, const uint16_t*, uint32_t);
static volatile uint32_t burst, skip;
void pn_cx_display_timer(uint32_t id) {
    if (burst)
        --burst;
    else if ((skip ^= 1u))
        return;
    pn_display_timer(id);
}

static void drain_writes(void) {
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" : : "r"(0u) : "memory");
}

static __attribute__((noinline)) int present_ui(struct pncx_scanout* out, const uint16_t* src,
                                                void* arg) {
    uint32_t back = PAIR[0], front = out->base;
    if (!back || (front != PN_CX_FRONT_BASE && front != back) ||
        arg != (const void*)(pn_display_task + 1) || (uintptr_t)src != pn_display_task[2] ||
        STAGE != PNBA_STAGE_END || !pn_cx_lcd_probe() || LCD[4] != front ||
        pn_display_panel[0] != (uintptr_t)LCD || pn_display_panel[1] != front ||
        pn_display_panel[2] != front)
        return pncx_present_ui(out, src, pn_cx_cached(front));

    if (PAIR[1] && !(LCD[8] & NEXT_BASE)) {
        /* A second notification arrived before the previous base latched.
         * Request another native VCOMP without polling or holding off IRQ. */
        pn_display_request();
        return 1;
    }
    if (!burst && (out->control & 0x100u) && !((uintptr_t)src & 3u) &&
        pn_display_task[4] == FRAME_BYTES && (uintptr_t)src >= 0x10000000u &&
        (uintptr_t)src <= 0x14000000u - FRAME_BYTES) {
        if (!pn_cx_different(out->pixels, src, out->stride))
            return 1;
        burst = 5;
        skip = 0;
    }
    uint32_t next = front == back ? PN_CX_FRONT_BASE : back;
    out->pixels = (volatile uint16_t*)(uintptr_t)next;
    if (!pncx_present_ui(out, src, 0))
        return 0;
    uint32_t old = pnba_lock();
    if (LCD[4] != front || (LCD[6] & ~0x3000u) != out->control || pncx_stride(LCD) != out->stride) {
        pnba_unlock(old);
        return 0;
    }
    /* pncx_present_ui drained the WT pixel stores. Keep the guest's
     * CPU and DMA descriptors paired for direct writers and PM restore. */
    pn_display_panel[1] = pn_display_panel[2] = next;
    LCD[4] = next;
    LCD[5] = next;
    drain_writes();
    LCD[10] = NEXT_BASE;
    drain_writes();
    PAIR[1] = next;
    pnba_unlock(old);
    return 1;
}

#ifdef PNND_LCD_SLOT
/* First-generation CX uses GPIO 2.7 for the panel selector. The CX II
 * service calls a different GPIO device and enables the SSP before
 * queuing the first word. Follow the stock CX transaction order instead.
 * Ndless enters here with interrupts masked. The transferred groups are
 * at most five 9-bit words, fitting either PL022 FIFO without refilling. */
extern void pn_ssp_open(void);
extern void pn_ssp_close(void);
extern void pn_cx_blank_rgb(unsigned dst, unsigned bytes);
static __attribute__((target("thumb"), noinline)) void
panel_write(unsigned command, const uint8_t* data, unsigned count) {
    volatile uint32_t* const ssp = (volatile uint32_t*)0x90040000u;
    volatile uint8_t* const select = (volatile uint8_t*)0x90000094u;
    if (count > 4)
        return;
    /* A short-lived app may exit before the compatibility handler has
     * observed all twelve LCD transactions. Start each setup with the
     * paired handler's original allowance, including repeat launches. */
    if (command == 0xb0u && count && (data[0] & 0x80u)) {
        /* Resolve the counter from the relocated code and its reset
         * immediate, only inside this copy of the paired resource. */
        uintptr_t counter = *(const volatile uint32_t*)(PNND_STAGE_ADDRESS + 0xc00u);
        if (counter == PNND_STAGE_ADDRESS + 0x1efc4u)
            *(volatile uint32_t*)counter = *(const volatile uint8_t*)(PNND_STAGE_ADDRESS + 0xbd8u);
    }
    /* Do not gate a bus already in use. Save and restore the selector
     * only while the two first-generation gates are exclusively held. */
    if (!(*(volatile uint32_t*)0x900b0018u & 1u) || !(ASIC_BUS & 0x800u))
        return;
    pn_ssp_open();
    uint32_t format = ssp[0];
    if (ssp[1] || ssp[5] || ssp[9] || (ssp[3] & 0x15u) != 1 || ssp[4] < 2 || (ssp[4] & 1u))
        goto close;
    /* Ndless changes the panel back before restoring the PL111 layout.
     * Discard the old square frame while it still has its original axes.
     * The PL111 itself is unmapped in this callback. Touch only the
     * reserved DMA surface in the matching layout. */
    if (command == 0xb0u && count == 2 && data[0] == 0x11 && data[1] == 0xf0 &&
        !pn_cx_cached(PN_CX_FRONT_BASE)) {
        pn_cx_blank_rgb(PN_CX_FRONT_BASE, PN_CX_FRONT_BYTES);
        if (PAIR[0])
            pn_cx_blank_rgb(PAIR[0], PN_CX_FRONT_BYTES);
    }
    uint8_t saved = *select;
    *select = saved & 0x7fu;
    /* Preserve the stock clock dividers. Use SPI mode 3, 9-bit frames. */
    ssp[0] = (format & 0xff00u) | 0xc8u;
    ssp[2] = command;
    for (unsigned i = 0; i < count; ++i)
        ssp[2] = 0x100u | data[i];
    ssp[1] = 2;
    for (unsigned n = 4096; n; --n) {
        uint32_t status = ssp[3];
        if (status & 4u)
            (void)ssp[2];
        else if ((status & 0x11u) == 1u)
            break;
    }
    ssp[1] = 0;
    ssp[0] = format;
    *select = saved;
close:
    pn_ssp_close();
}
#endif

/* The paired r2023 loader normally infers scan direction from an OS
 * mirror pointer. CX II leaves that slot empty. Populate it from
 * the live write-through scanout on column panels, before any autostart.
 * The OS row mirror is cacheable and allocated for just 320x240. The
 * compatibility timings can fetch 320x320, even though 80 rows are hidden.
 * Both nl_lcd_blit and older applications then use Ndless's existing
 * rotation support. Bind the first-generation SPI callback directly and
 * leave its calling convention intact. cx_activate publishes staged RAM
 * copy to I/D caches. No changes to the stored resource or applications. */
ENTRY("bind") int pn_cx_lcd_bind(void) {
#ifndef PNND_LCD_SLOT
    return 0;
#else
    if (!pn_cx_lcd_probe())
        return 0;
    if (pncx_stride(LCD) == HEIGHT) {
        /* r2023 selects the same row of two 50-entry tables. Resolve it
         * at link time since the SDK hasn't initialized its OS index yet. */
        _Static_assert(PNND_LCD_SLOT < 50, "r2023 LCD dispatch row out of range");
        volatile uint32_t* branch = (volatile uint32_t*)(PNND_STAGE_ADDRESS + 0xa6cu);
        volatile uint32_t* send =
            (volatile uint32_t*)(PNND_STAGE_ADDRESS + 0x1acc4u) + PNND_LCD_SLOT;
        volatile uint32_t* mirror = send + 50;
        if (*branch != 0x1a000006u || *mirror || *send != (uintptr_t)pn_display_spi ||
            !pn_display_task[2] || pn_display_task[4] != FRAME_BYTES)
            return 0;
        *mirror = (uintptr_t)&LCD[4];
        *send = (uintptr_t)panel_write;
    }
    return 1;
#endif
}

static int boot_pair(uint32_t front, const void* back) {
    uint32_t src = (uint32_t)(uintptr_t)back;
    return STAGE && STAGE < PNBA_STAGE_END && FRAME == front && LCD[4] == front &&
           (front == PN_CX_FRONT_BASE || front >= 0x11700000u) &&
           front <= 0x14000000u - FRAME_BYTES && !(front & 7u) &&
           pn_display_task[0] == (uint32_t)(uintptr_t)(pn_display_task + 1) &&
           pn_display_task[2] == src && pn_display_task[4] == FRAME_BYTES && !(src & 3u) &&
           src >= 0x10000000u && src <= 0x14000000u - FRAME_BYTES &&
           (src + FRAME_BYTES <= front || front + FRAME_BYTES <= src) && pn_cx_lcd_probe();
}

/* Only the dedicated LDF presentation calls here. The caller still frees
 * its original decoded resource. RGB/BGR and row/W layouts share CM's
 * compositor without allocating, rotating or retaining a second surface. */
void pn_cx_ldf(void* dst, const void* src, uint32_t n) {
    uint32_t old = pnba_lock();
    uint32_t front = LCD[4];
    if (n == FRAME_BYTES && !((uintptr_t)src & 3u) && boot_pair(front, dst)) {
        pnba_plate((volatile void*)(uintptr_t)front, src, pncx_stride(LCD), !(LCD[6] & 256u));
        if (pn_cx_cached(front))
            for (uint32_t p = front & ~31u; p < front + n; p += 32)
                __asm__ volatile("mcr p15,0,%0,c7,c10,1" ::"r"(p) : "memory");
        __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0) : "memory");
        pnba_unlock(old);
        return;
    }
    pnba_unlock(old);
    pn_display_copy(dst, src, n);
}

static uint32_t parked;
static __attribute__((noinline)) int keep_boot(const struct pncx_scanout* out, const uint16_t* src,
                                               void* arg) {
    if (STAGE == PNBA_STAGE_END && !parked)
        return 0;
    volatile uint32_t* cursor = LCD + 0xc10 / 4;
    if (arg == (const void*)(pn_display_task + 1) && boot_pair(out->base, src) && pnba_blank(src)) {
        if (STAGE >= PNBA_STAGE_DOCUMENTS && (LCD[0xc00 / 4] & 1u))
            pnba_park_clock(cursor, out->stride, &parked);
        /* A blank transfer keeps the plate alive even when no filesystem
         * calls are made. Skip the retained-event observer at entry. */
        pnna_tick();
        return 1;
    }
    if (STAGE && arg == (const void*)(pn_display_task + 1)) {
        STAGE = PNBA_STAGE_END;
        pnba_release_clock(cursor, out->stride, parked);
        parked = 0;
    }
    return 0;
}
#endif

/* Only the final panel transfer needs a layout conversion. Leave all other
 * DMA users, row-buffer updates and the original completion handler intact. */
ENTRY("present")
int pn_cx_lcd_transfer(uint32_t channel, const uint16_t* src, volatile uint16_t* dst, uint32_t len,
                       void (*done)(uint32_t, void*), void* arg) {
    volatile uint32_t* lcd = LCD;
    struct pncx_scanout out = {
        lcd, dst, (uint32_t)(uintptr_t)dst, lcd[6] & ~0x3000u, pncx_stride(lcd), 0, 0};
    int ok = !channel && len == WIDTH * HEIGHT * sizeof(*src);
    if (ok) {
#ifdef PN_CX_BOOT_PLATE
        ok = keep_boot(&out, src, arg) || present_ui(&out, src, arg);
#else
        ok = pncx_present_ui(&out, src, pn_cx_cached(out.base));
#endif
    }
    if (done)
        done(ok, arg);
    return ok ? 0 : -1;
}

/* The native cursor service owns shape generation, palette, lifetime and
 * visibility. Convert the final 32x32 tile and its logical position only.
 * Bank changes stay under the same dispatcher as the guest's requests. */
ENTRY("cursor")
void pn_cx_lcd_cursor(const uint32_t* device, uint32_t* request) {
    const uint32_t* descriptor = (const uint32_t*)(uintptr_t)device[7];
    uint32_t* cursor = (uint32_t*)(uintptr_t)descriptor[19];
    volatile uint32_t* lcd = LCD;
    uint32_t op = request[0];
#ifdef PN_CX_BOOT_PLATE
    /* The first show can precede VCOMP. Park before enabling scanout. */
    if (op == 1004 && cursor && !parked && STAGE >= PNBA_STAGE_DOCUMENTS &&
        STAGE < PNBA_STAGE_END) {
        uint32_t old = pnba_lock();
        if (boot_pair(lcd[4], (const void*)(uintptr_t)pn_display_task[2]))
            pnba_park_clock(lcd + 0xc10 / 4, pncx_stride(lcd), &parked);
        pnba_unlock(old);
    }
#endif
    if (!cursor || (op != 1001 && op != 1002 && op != 1005)) {
        extern void pn_display_cursor(const uint32_t*, uint32_t*);
        pn_display_cursor(device, request);
        if ((op != 1 && op != 101) || request[2] || !cursor)
            return;
    }
    request[2] = 0;
    if (op == 1005) {
        lcd[0xc00 / 4] &= ~1u; /* Retain the selected tile when hidden. */
        cursor[5] = 0;
        return;
    }
    if (op == 1001)
        cursor[0] = request[3];
    if (op == 1002)
        cursor[4] = request[4];
    const uint8_t* tile = op == 1001 ? 0 : (const uint8_t*)(uintptr_t)cursor[4];
    uint32_t base = lcd[4];
    struct pncx_scanout out = {
        lcd, (volatile uint16_t*)(uintptr_t)base, base, lcd[6] & ~0x3000u, pncx_stride(lcd), 0, 0};
    /* As on CM, an animated clock uploads its next tile without replaying
     * the logical centre over the position selected by the display owner. */
    if (op == 1002) {
        if (!pncx_cursor_shape(&out, tile, PNCX_ROTATED))
            request[2] = (uint32_t)-15;
        return;
    }
#ifdef PN_CX_BOOT_PLATE
    if (op == 1001 && parked) {
        if (cursor[0] == PNBA_CLOCK_CENTER &&
            lcd[0xc10 / 4] == pnba_clock_xy(out.stride, PNBA_CLOCK_PARK))
            return;
        parked = 0;
    }
#endif
    int x = (int16_t)cursor[0], y = (int16_t)(cursor[0] >> 16);
    if (!pncx_cursor(&out, x, y, tile, PNCX_ROTATED))
        request[2] = (uint32_t)-15;
}
