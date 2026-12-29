/* SPDX-License-Identifier: MIT
 * Firmware-free ARM926 application for the headless CX model only.
 * Execute via cx64_raster_model.py, never package as a handheld program. */
#include <stdint.h>
#include "pn_decoder_animation.h"
#include "pn_boot_display_handoff.h"
#include "pn_cx_scanout.h"
#include "pn_stage_record.h"

#define REG ((volatile uint32_t*)0xc0000000u)
#define OLD ((uint16_t*)PNDA_DECODER_FRAME)
extern uint16_t NEW[76800], RGB[76800];
#define RESULT ((volatile uint32_t*)0x10020000u)

static __attribute__((noreturn)) void finish(unsigned status) {
    *RESULT = status;
    ((void (*)(void))0x1000f000u)();
    for (;;) {
    }
}

#define CHECK(test)                                                                                \
    do {                                                                                           \
        if (!(test))                                                                               \
            finish(__LINE__);                                                                      \
    } while (0)

static uint32_t next_compare(struct pncx_scanout* screen) {
    for (unsigned i = 0; i < 1000000; ++i)
        if (REG[8] & 8u)
            return pncx_vcomp(screen);
    finish(__LINE__);
}

void __attribute__((section(".entry"), noreturn)) start(enum pncx_pixels order) {
    volatile uint32_t* r = REG;
    struct pncx_scanout screen = {0};
    /* Emulate what stock hands off. Only this fixture starts the timer
     * and panel. The decoder must leave their configuration alone. */
    *(volatile uint32_t*)0x900d0028u = 0x80;
    const uint32_t* timing = (const uint32_t*)0xa400fc30u;
    for (unsigned i = 0; i < 4; i++)
        r[i] = timing[i];
    r[4] = r[5] = 0x13fb5000u;
    r[6] = 0x92d;
    pnda_move_input(0x12000000u, 196611u);
    CHECK(pnda_begin());
    pnda_progress(PN_STAGE_LZMA, 1, 2);
    CHECK(pnda_handoff());
    CHECK(r[4] == (uint32_t)OLD && r[5] == r[4] && r[6] == 0x92d);
    unsigned columns = pncx_stride(r) == 240;
    const uint16_t* source = order == (columns ? PNCX_COLUMNS : PNCX_ROWS) ? NEW : RGB;
    CHECK(pncx_first_frame(&screen, r, OLD, (uint32_t)NEW, NEW, source, order, 0));
    CHECK(!pncx_first_frame(&screen, r, OLD, (uint32_t)NEW, NEW, NEW, PNCX_COLUMNS, 0));
    CHECK(!next_compare(&screen) && screen.previous == (uint32_t)OLD);
    CHECK(next_compare(&screen) == (uint32_t)OLD && !screen.previous);
    CHECK(!pncx_vcomp(&screen));
    /* The original owner may now reuse the old frame. */
    for (unsigned i = 0; i < 76800; ++i)
        OLD[i] = 0xffff;
#ifdef PNCX_REFERENCE
    /* The model fixture supplies an untouched source plane and the active
     * cursor tile at a second address. Never bake the cursor into VRAM. */
    const struct pncx_cx2_pointer* guest = (const struct pncx_cx2_pointer*)0x10610000u;
    CHECK(pncx_cx2_cursor(&screen, guest, (const uint8_t*)(guest + 1)));
    finish(0);
#else
    r[6] |= 0x3000;
    struct pncx_rect a = {0, 8, 9, 5};
    for (unsigned y = 8; y < 13; ++y)
        for (unsigned x = 0; x < 9; ++x)
            RGB[320 * y + x] = 0xf800;
    CHECK(pncx_present(&screen, RGB, PNCX_ROWS, a, 0));
    a = (struct pncx_rect){301, 230, 19, 10};
    for (unsigned x = 301; x < 320; ++x)
        for (unsigned y = 230; y < 240; ++y)
            RGB[x * 240 + 239 - y] = 0xffe0;
    CHECK(pncx_present(&screen, RGB, PNCX_ROTATED, a, 0));
    CHECK(!pncx_present(&screen, NEW, PNCX_ROTATED, a, 0));
    ++a.width;
    CHECK(!pncx_present(&screen, RGB, PNCX_ROTATED, a, 0));
    uint8_t tile[256];
    for (unsigned i = 0; i < 256; ++i)
        tile[i] = 0xaa;
    for (unsigned i = 0; i < 4; ++i) {
        unsigned bit = (i + 4) * 32 + 31 - 2;
        unsigned shift = (3u - (bit & 3u)) * 2u;
        tile[bit / 4] = (tile[bit / 4] & ~(3u << shift)) | (i << shift);
    }
    r[0xc08 / 4] = 0x00ff00;
    r[0xc0c / 4] = 0xff00ff;
    r[0xc00 / 4] = 1;
    CHECK(pncx_cursor(&screen, 15, 19, tile, PNCX_ROTATED));
    /* Move the CX II cursor to (-4, 6) without changing the active tile. */
    struct pncx_cx2_pointer move = {.control = 1, .xy = 202, .clip = 0x400};
    CHECK(pncx_cx2_cursor(&screen, &move, 0));
    CHECK(r[0xc00 / 4] == 0x11 && r[0xc10 / 4] == (columns ? 6u : 6u << 16) &&
          r[0xc14 / 4] == (columns ? 0x400u : 4u));
    finish(0);
#endif
}
