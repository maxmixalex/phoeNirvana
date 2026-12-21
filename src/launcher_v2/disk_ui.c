/* SPDX-License-Identifier: MIT
 * Original-OS disk setup. Borrow the same framebuffer as the boot animation.
 * Rows and hotkeys are 1-based. No storage operations while polling keys.
 */
#include "disk_ui.h"
#include "disk_font.private.h"
#include "pn_launcher_animation.h"
enum { WHITE = 0xffff, GREY = 0xbdf7, TRACK = 0x4208, BLACK = 0 };
typedef struct pnba_state Screen;
static uint16_t color(Screen* s, uint16_t c) {
    return s->format == PNBA_RGB565 ? c : (uint16_t)((c & 0x7e0) | ((c & 31) << 11) | (c >> 11));
}
static void rect(Screen* s, unsigned x, unsigned y, unsigned w, unsigned h, unsigned c) {
    uint16_t v = color(s, c);
    for (unsigned i = 0; i < h; i++) {
        volatile uint16_t* p = s->pixels + s->stride * (y + i) + x;
        for (unsigned j = 0; j < w; j++)
            p[j] = v;
    }
}
static unsigned text(Screen* s, const char* label, unsigned x, unsigned y, uint16_t c) {
    uint16_t ink = color(s, c);
    while (*label) {
        unsigned ch = (uint8_t)*label++;
        if (ch < 32 || ch > 126 || pn_boot_font_map[ch - 32] == 255)
            ch = '?';
        const struct pn_boot_glyph* g = &pn_boot_font_glyphs[pn_boot_font_map[ch - 32]];
        if (x + g->advance > 310)
            break;
        for (unsigned i = 0; i < 13; i++)
            for (unsigned j = 0; j < g->width; j++)
                if (g->rows[i] & (128 >> j))
                    s->pixels[(y + i) * s->stride + x + g->bearing + j] = ink;
        x += g->advance;
    }
    return x;
}
static unsigned centered(const char* label) {
    unsigned width = 0;
    while (*label) {
        unsigned ch = (uint8_t)*label++;
        if (ch < 32 || ch > 126 || pn_boot_font_map[ch - 32] == 255)
            ch = '?';
        width += pn_boot_font_glyphs[pn_boot_font_map[ch - 32]].advance;
    }
    return width < 300 ? (320 - width) / 2 : 10;
}
static void center(Screen* s, const char* label, unsigned y, unsigned c) {
    text(s, label, centered(label), y, c);
}
void pn_boot_hint(struct pnla_state* a, int visible) {
    if (!a->render.active)
        return;
    const struct pnla_ops* ops = a->ops;
    uint32_t mask = ops->lock(a->owner);
    ops->prepare(a->owner);
    if (visible)
        center(&a->render, "Hold EE for boot menu", 218, GREY);
    else
        rect(&a->render, 0, 218, 320, 13, BLACK);
    ops->publish(a->owner, a->render.pixels, a->render.stride, 218, 13);
    ops->unlock(a->owner, mask);
}
static void panel(Screen* s, const char* title, const char* detail) {
    /* Keep the logo at its normal boot position. */
    rect(s, 0, 0, 320, 61, BLACK);
    rect(s, 0, 95, 320, 145, BLACK);
    center(s, title, 106, WHITE);
    center(s, detail, 122, GREY);
}
static void draw(Screen* s, const char* title, const char* detail, const char* const* items,
                 unsigned count, unsigned selected) {
    panel(s, title, detail);
    for (unsigned i = 0; i < count; i++) {
        unsigned y = 139 + 15 * i;
        char num[3] = {'1' + i, '.', 0};
        unsigned ink = i == selected ? BLACK : WHITE;
        if (i == selected)
            rect(s, 52, y, 215, 15, WHITE);
        text(s, num, 61, y + 1, ink);
        text(s, items[i], 80, y + 1, ink);
    }
    center(s, count > 1 ? "Tab  Next       Enter  Select       Esc  Exit" : "Enter  OK", 221, GREY);
}
static void decimal(char* str, unsigned n) {
    unsigned t = 0;
    while (n >= 10) {
        t++;
        n -= 10;
    }
    str[0] = t ? '0' + t : ' ';
    str[1] = '0' + n;
}
/* The eleven header and transaction sectors occupy space on the host.
 * Scale against actual file bytes so the bar fills only after the final write.
 */
void pn_disk_bar(struct pnla_state* a, unsigned phase, unsigned done, unsigned mib, int growing) {
    if (!a->render.active || mib > 80 || !mib)
        return;
    unsigned size = (mib << 20) + 22528u;
    if (done > size)
        return;
    unsigned tag = (phase << 16) | (done >> 17) | (done == size ? 0x8000 : 0);
    if (a->render.stage == tag)
        return;
    unsigned old = a->render.stage >> 16;
    Screen* s = &a->render;
    const struct pnla_ops* ops = a->ops;
    uint32_t mask = ops->lock(a->owner);
    ops->prepare(a->owner);
    if (old != phase) {
        panel(s, growing ? "Expanding disk" : "Creating disk",
              phase == 1 ? "Writing disk.pnsc.tns" : "Checking disk.pnsc.tns");
        center(s, "Keep the calculator on.", 218, GREY);
    }
    unsigned fill = 0, acc = 0;
    for (unsigned i = 0; i < 160; i++) {
        acc += done;
        if (acc >= size) {
            ++fill;
            acc -= size;
        }
    }
    rect(s, 80, 150, 160, 3, TRACK);
    rect(s, 80, 150, fill, 3, WHITE);
    char amount[] = "00 / 00 MiB";
    decimal(amount, done >> 20);
    decimal(amount + 5, mib);
    rect(s, 125, 168, 75, 15, BLACK);
    center(s, amount, 168, WHITE);
    ops->publish(a->owner, s->pixels, s->stride, old != phase ? 0 : 150, old != phase ? 240 : 33);
    a->render.stage = tag;
    ops->unlock(a->owner, mask);
}
static unsigned key(const volatile uint16_t* k) {
    if (k[6] & 128)
        return 8;
    if (k[0] & 2)
        return 7;
    if (k[6] & 512)
        return k[7] & 256 ? 9 : 6;
    if (k[1] & 128)
        return 1;
    if (k[6] & 16)
        return 2;
    if (k[1] & 8)
        return 3;
    if (k[2] & 128)
        return 4;
    if (k[5] & 64)
        return 5;
    return 0;
}
int pn_disk_menu(struct pnla_state* a, const volatile uint16_t* keys, const char* title,
                 const char* detail, const char* const* items, unsigned count) {
    if (!a || !a->render.active || !keys || !count || count > 5)
        return 0;
    const struct pnla_ops* ops = a->ops;
    unsigned cursor = 0;
    for (;;) {
        unsigned mask = ops->lock(a->owner);
        ops->prepare(a->owner);
        draw(&a->render, title, detail, items, count, cursor);
        ops->publish(a->owner, a->render.pixels, a->render.stride, 0, 240);
        ops->unlock(a->owner, mask);
        while (key(keys)) {
        }
        unsigned k;
        do {
            k = key(keys);
        } while (!k);
        while (key(keys)) {
        }
        if (k == 8)
            return 0;
        if (k == 7)
            return cursor + 1;
        if (k == 6)
            cursor = cursor + 1 < count ? cursor + 1 : 0;
        else if (k == 9)
            cursor = cursor ? cursor - 1 : count - 1;
        else if (k <= count)
            cursor = k - 1;
    }
}
