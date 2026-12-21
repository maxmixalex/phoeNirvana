/* SPDX-License-Identifier: MIT
 * Original-OS disk setup. Borrow the same framebuffer as the boot animation.
 * Rows and hotkeys are 1-based. No storage operations while polling keys.
 */
#include "disk_ui.h"
#include "pn_launcher_animation.h"
#include "disk_font.private.h"
enum {
    WHITE = 0xffff,
    TEXT = 0xdedc,
    LINE = 0x22aa,
    ACCENT = 0x66ff,
    DARK = 0x08a3,
    BLACK = 0,
    SELECTED = 0x35dc,
    MUTE = 0x8d15
};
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
static void panel(Screen* s, const char* title, const char* detail) {
    /* Leave the logo pixels in the original 52,62 .. 266,94 rectangle. */
    rect(s, 0, 0, 320, 61, BLACK);
    rect(s, 0, 95, 320, 145, BLACK);
    rect(s, 0, 0, 320, 20, DARK);
    rect(s, 0, 19, 320, 1, LINE);
    for (unsigned i = 0; i < 3; i++)
        rect(s, 11 + 4 * i, 6, 2, 8, ACCENT);
    text(s, "SYSTEM SETUP", 30, 3, ACCENT);
    text(s, "REV  25", 268, 3, MUTE);
    rect(s, 17, 39, 286, 1, LINE);
    rect(s, 17, 37, 286, 1, LINE);
    rect(s, 26, 30, 106, 17, BLACK);
    text(s, title, 33, 32, WHITE);
    rect(s, 17, 107, 286, 1, LINE);
    text(s, detail, 22, 111, ACCENT);
    rect(s, 0, 217, 320, 23, DARK);
    rect(s, 0, 217, 320, 1, LINE);
}
static void draw(Screen* s, const char* title, const char* detail, const char* const* items,
                 unsigned count, unsigned selected) {
    panel(s, title, detail);
    for (unsigned i = 0; i < count; i++) {
        unsigned y = 129 + 16 * i;
        char num[2] = {'1' + i, 0};
        int active = i == selected;
        if (active)
            rect(s, 17, y, 286, 16, SELECTED);
        text(s, num, 26, y + 1, active ? BLACK : ACCENT);
        rect(s, 41, y + 3, 1, 10, active ? DARK : LINE);
        text(s, items[i], 52, y + 1, active ? BLACK : TEXT);
        if (active)
            text(s, ">", 286, y + 1, BLACK);
    }
    text(s, "Tab", 12, 222, WHITE);
    text(s, "Next", 32, 222, MUTE);
    text(s, "1-5", 84, 222, WHITE);
    text(s, "Pick", 104, 222, MUTE);
    text(s, "Enter", 157, 222, WHITE);
    text(s, "Select", 184, 222, MUTE);
    text(s, "Esc", 259, 222, WHITE);
    text(s, "Exit", 279, 222, MUTE);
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
 * Scale against actual file bytes so the bar fills only after the final write. */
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
        panel(s, growing ? "EXPAND DISK" : "CREATE DISK",
              phase == 1 ? "1 / 2    Building disk.pnsc.tns" : "2 / 2    Checking disk.pnsc.tns");
        text(s, "Keep the calculator on.", 14, 222, ACCENT);
        rect(s, 22, 149, 276, 13, LINE);
    }
    unsigned fill = 0, acc = 0;
    for (unsigned i = 0; i < 270; i++) {
        acc += done;
        if (acc >= size) {
            ++fill;
            acc -= size;
        }
    }
    rect(s, 23, 150, 274, 11, BLACK);
    rect(s, 25, 152, fill, 7, SELECTED);
    char amount[] = "00 / 00 MiB";
    decimal(amount, done >> 20);
    decimal(amount + 5, mib);
    rect(s, 125, 168, 75, 15, BLACK);
    text(s, amount, 135, 168, WHITE);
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
