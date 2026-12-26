/* SPDX-License-Identifier: MIT
 * First-generation CX display owner for the non-CAS 6.4 guest.
 * Keep the model's inherited PL111 timing, scanout and power state. The
 * guest display supervisor owns the RGB565 row buffer and VCOMP sequence.
 */
#include "pn_cx_scanout.h"
#include "pn_legacy_lcd_context.h"

#define ENTRY(name) __attribute__((section(".cx." name), used, noinline))
#define LCD ((volatile uint32_t*)0xc0000000u)
enum { WIDTH = 320, HEIGHT = 240, BPP = 16 };

ENTRY("probe") int pn_cx_lcd_probe(void) {
    volatile uint32_t* lcd = LCD;
    return pn_lcd_stride(lcd[0], lcd[1], lcd[2]) != 0 && (lcd[6] & 0xebfu) == 0x82du;
}

/* Match the OS device request layout and retain its panel type. Do not
 * initialize CX II panel hardware or publish its unmapped video address.
 * OFF/ON below refer to the guest driver's ownership only. */
ENTRY("control") void pn_cx_lcd_control(const uint32_t* device, uint32_t* request) {
    const uint32_t* descriptor = (const uint32_t*)(uintptr_t)device[7];
    uint32_t* panel = (uint32_t*)(uintptr_t)descriptor[19];
    request[2] = 0;
    switch (request[0]) {
    case 1:
    case 101:
    case 1001:
        panel[0] = 1;
        break;
    case 7:
    case 100:
    case 1007:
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
             pncx_present(&out, src, PNCX_ROWS, (struct pncx_rect){0, 0, WIDTH, HEIGHT}, 1);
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
    int x = (int16_t)cursor[0], y = (int16_t)(cursor[0] >> 16);
    if (!pncx_cursor(&out, x, y, tile, PNCX_ROTATED))
        request[2] = (uint32_t)-15;
}
