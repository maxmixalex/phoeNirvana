/* SPDX-License-Identifier: MIT
 * First-generation CX display owner for the non-CAS 6.4 guest.
 * Keep the model's inherited PL111 timing, scanout and power state. The
 * guest display supervisor owns the RGB565 row buffer and VCOMP sequence.
 */
#include "../cx_power/cx_wait_ticks.h"
#include "../native_app/pn_ndless_resource.h"
#include "pn_boot_animation.h"
#include "pn_cx_scanout.h"
#include "pn_legacy_lcd_context.h"

#define ENTRY(name) __attribute__((section(".cx." name), used, noinline))
#define LCD ((volatile uint32_t*)0xc0000000u)
enum { WIDTH = 320, HEIGHT = 240, BPP = 16 };

ENTRY("probe") int pn_cx_lcd_probe(void) {
    volatile uint32_t* lcd = LCD;
    return pn_lcd_stride(lcd[0], lcd[1], lcd[2]) != 0 && (lcd[6] & 0xebfu) == 0x82du;
}

/* CX 4.5.0.1180 uses the PL111 power / enable sequence at 10024258
 * and 10024778. Save the live geometry and colour routing rather than
 * assuming a particular panel. No SSP or GPIO transaction is needed:
 * we leave the external panel in its existing mode. */
static struct {
    uint32_t timing[6], control, mask, bus;
    uint32_t cursor[6], tiles[256];
} sleeping;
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
#define DISPLAY ((const volatile uint32_t*)0x11362b44u)
#define FRAME_BYTES (WIDTH * HEIGHT * 2u)
extern void pnna_tick(void);

/* The paired r2023 loader normally infers scan direction from an OS
 * mirror pointer. 6.4 leaves that slot empty on CX II. Populate it from
 * the actual display supervisor on column panels, before any autostart.
 * Both nl_lcd_blit and older applications then use Ndless's existing
 * rotation support. Only its SPI send call needs the guest's packed ABI,
 * independent of the physical ASIC. cx_activate publishes the staged RAM
 * copy to I/D caches. No changes to the stored resource or applications. */
ENTRY("bind") int pn_cx_lcd_bind(void) {
    if (!pn_cx_lcd_probe())
        return 0;
    if (pn_lcd_stride(LCD[0], LCD[1], LCD[2]) == HEIGHT) {
        /* r2023 spi_send branch and OS table entries for 6.4 non-CAS. */
        volatile uint32_t* branch = (volatile uint32_t*)(PNND_STAGE_ADDRESS + 0xa6cu);
        volatile uint32_t* send = (volatile uint32_t*)(PNND_STAGE_ADDRESS + 0x1ad80u);
        volatile uint32_t* mirror = (volatile uint32_t*)(PNND_STAGE_ADDRESS + 0x1ae48u);
        if (*branch != 0x1a000006u || *mirror || *send != 0x10010838u || !DISPLAY[2] ||
            DISPLAY[4] != FRAME_BYTES)
            return 0;
        *mirror = (uintptr_t)&DISPLAY[2];
        *branch = 0xea000006u; /* BNE -> B, same target */
    }
    return 1;
}

static int boot_pair(uint32_t front, const void* back) {
    uint32_t src = (uint32_t)(uintptr_t)back;
    return STAGE && STAGE < PNBA_STAGE_END && FRAME == front && LCD[4] == front &&
           front >= 0x11700000u && front <= 0x14000000u - FRAME_BYTES && !(front & 7u) &&
           DISPLAY[0] == (uint32_t)(uintptr_t)(DISPLAY + 1) && DISPLAY[2] == src &&
           DISPLAY[4] == FRAME_BYTES && !(src & 3u) && src >= 0x10000000u &&
           src <= 0x14000000u - FRAME_BYTES &&
           (src + FRAME_BYTES <= front || front + FRAME_BYTES <= src) && pn_cx_lcd_probe();
}

/* Only the dedicated LDF presentation calls here. The caller still frees
 * its original decoded resource. RGB/BGR and row/W layouts share CM's
 * compositor without allocating, rotating or retaining a second surface. */
void pn_cx_ldf(void* dst, const void* src, uint32_t n) {
    uint32_t old = pnba_lock();
    uint32_t front = LCD[4];
    if (n == FRAME_BYTES && !((uintptr_t)src & 3u) && boot_pair(front, dst)) {
        pnba_plate((volatile void*)(uintptr_t)front, src, pn_lcd_stride(LCD[0], LCD[1], LCD[2]),
                   !(LCD[6] & 256u));
        for (uint32_t p = front & ~31u; p < front + n; p += 32)
            __asm__ volatile("mcr p15,0,%0,c7,c10,1" ::"r"(p) : "memory");
        __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(0) : "memory");
        pnba_unlock(old);
        return;
    }
    pnba_unlock(old);
    ((void (*)(void*, const void*, uint32_t))(uintptr_t)0x10424be8u)(dst, src, n);
}

static uint32_t parked;
static __attribute__((noinline)) int keep_boot(const struct pncx_scanout* out, const uint16_t* src,
                                               void* arg) {
    if (STAGE == PNBA_STAGE_END && !parked)
        return 0;
    volatile uint32_t* cursor = LCD + 0xc10 / 4;
    if (arg == (const void*)(DISPLAY + 1) && boot_pair(out->base, src) && pnba_blank(src)) {
        if (STAGE >= PNBA_STAGE_DOCUMENTS && (LCD[0xc00 / 4] & 1u))
            pnba_park_clock(cursor, out->stride, &parked);
        /* A blank transfer keeps the plate alive even when no filesystem
         * calls are made. Skip the retained-event observer at entry. */
        pnna_tick();
        return 1;
    }
    if (STAGE && arg == (const void*)(DISPLAY + 1)) {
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
    struct pncx_scanout out = {lcd,
                               dst,
                               (uint32_t)(uintptr_t)dst,
                               lcd[6] & ~0x3000u,
                               pn_lcd_stride(lcd[0], lcd[1], lcd[2]),
                               0,
                               0};
    int ok = !channel && len == WIDTH * HEIGHT * sizeof(*src) &&
             (
#ifdef PN_CX_BOOT_PLATE
                 keep_boot(&out, src, arg) ||
#endif
                 pncx_present(&out, src, PNCX_ROWS, (struct pncx_rect){0, 0, WIDTH, HEIGHT}, 1));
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
        if (boot_pair(lcd[4], (const void*)(uintptr_t)DISPLAY[2]))
            pnba_park_clock(lcd + 0xc10 / 4, pn_lcd_stride(lcd[0], lcd[1], lcd[2]), &parked);
        pnba_unlock(old);
    }
#endif
    if (!cursor || (op != 1001 && op != 1002 && op != 1005)) {
        typedef void (*Native)(const uint32_t*, uint32_t*);
        ((Native)(uintptr_t)0x10009d1cu)(device, request);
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
    struct pncx_scanout out = {lcd,
                               (volatile uint16_t*)(uintptr_t)base,
                               base,
                               lcd[6] & ~0x3000u,
                               pn_lcd_stride(lcd[0], lcd[1], lcd[2]),
                               0,
                               0};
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
