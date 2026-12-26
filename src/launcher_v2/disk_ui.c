/* SPDX-License-Identifier: MIT
 * Original-OS setup, rendered directly into the borrowed boot framebuffer.
 * Menu layout is independent of the later guest boot animation.
 */
#include "disk_ui.h"
#include "disk_setup.h"
#include "pn_launcher_animation.h"
#include "pn_boot_logo.h"
#include "disk_font.private.h"

enum {
    WHITE = 0xffff,
    GREY = 0xbdf7,
    GOLD = 0xffe0,
    BLUE = 0x0015,
    INK = 0x000d,
    PAPER = 0xce7a,
    SHADOW = 0x0007,
    BLACK = 0,
    TRACK = 0x8c51
};
typedef struct pnba_state Screen;
static uint16_t color(Screen* s, uint16_t c) {
    return s->format == PNBA_RGB565 ? c : (uint16_t)((c & 0x7e0) | ((c & 31) << 11) | (c >> 11));
}
static void rect(Screen* s, unsigned x, unsigned y, unsigned w, unsigned h, unsigned c) {
    uint16_t v = color(s, c);
    for (unsigned i = 0; i < h; i++) {
        for (unsigned j = 0; j < w; j++)
            s->pixels[pnba_index(s->stride, x + j, y + i)] = v;
    }
}
static const struct pn_boot_glyph* glyph(unsigned ch) {
    if (ch < 32 || ch > 126 || pn_boot_font_map[ch - 32] == 255)
        ch = '?';
    return &pn_boot_font_glyphs[pn_boot_font_map[ch - 32]];
}
/* Original 5 by 9 terminal capitals, with two extra rows for descenders.
 * Bit 4 is the left edge. The native proportional face remains on the splash. */
static const uint8_t terminal[95][11] = {
    ['"' - 32] = {10, 10, 10},
    ['!' - 32] = {4, 4, 4, 4, 4, 4, 0, 4, 4},
    ['(' - 32] = {2, 4, 8, 8, 8, 8, 8, 4, 2},
    [')' - 32] = {8, 4, 2, 2, 2, 2, 2, 4, 8},
    ['+' - 32] = {0, 0, 4, 4, 31, 4, 4},
    [',' - 32] = {0, 0, 0, 0, 0, 0, 0, 6, 6, 4, 8},
    ['-' - 32] = {0, 0, 0, 0, 31},
    ['.' - 32] = {0, 0, 0, 0, 0, 0, 0, 6, 6},
    ['/' - 32] = {1, 1, 2, 2, 4, 8, 8, 16, 16},
    ['0' - 32] = {14, 17, 17, 19, 21, 25, 17, 17, 14},
    ['1' - 32] = {4, 12, 20, 4, 4, 4, 4, 4, 31},
    ['2' - 32] = {14, 17, 17, 1, 2, 4, 8, 16, 31},
    ['3' - 32] = {14, 17, 1, 1, 6, 1, 1, 17, 14},
    ['4' - 32] = {2, 6, 10, 18, 18, 31, 2, 2, 2},
    ['5' - 32] = {31, 16, 16, 30, 1, 1, 1, 17, 14},
    ['6' - 32] = {6, 8, 16, 16, 30, 17, 17, 17, 14},
    ['7' - 32] = {31, 1, 1, 2, 2, 4, 4, 8, 8},
    ['8' - 32] = {14, 17, 17, 17, 14, 17, 17, 17, 14},
    ['9' - 32] = {14, 17, 17, 17, 15, 1, 1, 2, 12},
    [':' - 32] = {0, 0, 6, 6, 0, 0, 6, 6},
    ['?' - 32] = {14, 17, 17, 1, 2, 4, 4, 0, 4},
    ['A' - 32] = {14, 17, 17, 17, 31, 17, 17, 17, 17},
    ['B' - 32] = {30, 17, 17, 17, 30, 17, 17, 17, 30},
    ['C' - 32] = {14, 17, 16, 16, 16, 16, 16, 17, 14},
    ['D' - 32] = {28, 18, 17, 17, 17, 17, 17, 18, 28},
    ['E' - 32] = {31, 16, 16, 16, 30, 16, 16, 16, 31},
    ['F' - 32] = {31, 16, 16, 16, 30, 16, 16, 16, 16},
    ['G' - 32] = {14, 17, 16, 16, 23, 17, 17, 17, 15},
    ['H' - 32] = {17, 17, 17, 17, 31, 17, 17, 17, 17},
    ['I' - 32] = {14, 4, 4, 4, 4, 4, 4, 4, 14},
    ['J' - 32] = {7, 2, 2, 2, 2, 2, 2, 18, 12},
    ['K' - 32] = {17, 17, 18, 20, 24, 20, 18, 17, 17},
    ['L' - 32] = {16, 16, 16, 16, 16, 16, 16, 16, 31},
    ['M' - 32] = {17, 27, 21, 21, 17, 17, 17, 17, 17},
    ['N' - 32] = {17, 17, 25, 25, 21, 19, 19, 17, 17},
    ['O' - 32] = {14, 17, 17, 17, 17, 17, 17, 17, 14},
    ['P' - 32] = {30, 17, 17, 17, 30, 16, 16, 16, 16},
    ['Q' - 32] = {14, 17, 17, 17, 17, 17, 21, 18, 13},
    ['R' - 32] = {30, 17, 17, 17, 30, 20, 18, 17, 17},
    ['S' - 32] = {15, 16, 16, 16, 14, 1, 1, 1, 30},
    ['T' - 32] = {31, 4, 4, 4, 4, 4, 4, 4, 4},
    ['U' - 32] = {17, 17, 17, 17, 17, 17, 17, 17, 14},
    ['V' - 32] = {17, 17, 17, 17, 17, 10, 10, 4, 4},
    ['W' - 32] = {17, 17, 17, 17, 17, 21, 21, 27, 17},
    ['X' - 32] = {17, 17, 10, 10, 4, 10, 10, 17, 17},
    ['Y' - 32] = {17, 17, 10, 10, 4, 4, 4, 4, 4},
    ['Z' - 32] = {31, 1, 2, 2, 4, 8, 8, 16, 31},
    ['[' - 32] = {7, 4, 4, 4, 4, 4, 4, 4, 4, 7},
    [']' - 32] = {28, 4, 4, 4, 4, 4, 4, 4, 4, 28},
    ['_' - 32] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 31},
    ['a' - 32] = {0, 0, 14, 1, 1, 15, 17, 17, 15},
    ['b' - 32] = {16, 16, 22, 25, 17, 17, 17, 17, 30},
    ['c' - 32] = {0, 0, 14, 17, 16, 16, 16, 17, 14},
    ['d' - 32] = {1, 1, 13, 19, 17, 17, 17, 17, 15},
    ['e' - 32] = {0, 0, 14, 17, 17, 31, 16, 16, 15},
    ['f' - 32] = {6, 9, 8, 8, 30, 8, 8, 8, 8},
    ['g' - 32] = {0, 0, 15, 17, 17, 17, 17, 15, 1, 17, 14},
    ['h' - 32] = {16, 16, 22, 25, 17, 17, 17, 17, 17},
    ['i' - 32] = {4, 0, 12, 4, 4, 4, 4, 4, 14},
    ['j' - 32] = {2, 0, 6, 2, 2, 2, 2, 2, 2, 18, 12},
    ['k' - 32] = {16, 16, 17, 18, 20, 24, 20, 18, 17},
    ['l' - 32] = {12, 4, 4, 4, 4, 4, 4, 4, 14},
    ['m' - 32] = {0, 0, 26, 21, 21, 21, 17, 17, 17},
    ['n' - 32] = {0, 0, 22, 25, 17, 17, 17, 17, 17},
    ['o' - 32] = {0, 0, 14, 17, 17, 17, 17, 17, 14},
    ['p' - 32] = {0, 0, 30, 17, 17, 17, 17, 17, 30, 16, 16},
    ['q' - 32] = {0, 0, 15, 17, 17, 17, 17, 17, 15, 1, 1},
    ['r' - 32] = {0, 0, 22, 25, 16, 16, 16, 16, 16},
    ['s' - 32] = {0, 0, 15, 16, 16, 14, 1, 1, 30},
    ['t' - 32] = {8, 8, 30, 8, 8, 8, 8, 9, 6},
    ['u' - 32] = {0, 0, 17, 17, 17, 17, 17, 19, 13},
    ['v' - 32] = {0, 0, 17, 17, 17, 10, 10, 4, 4},
    ['w' - 32] = {0, 0, 17, 17, 17, 21, 21, 21, 10},
    ['x' - 32] = {0, 0, 17, 17, 10, 4, 10, 17, 17},
    ['y' - 32] = {0, 0, 17, 17, 17, 17, 17, 15, 1, 17, 14},
    ['z' - 32] = {0, 0, 31, 1, 2, 4, 8, 16, 31},
};
enum { NORMAL = 0, CELL = 1, BOLD = 2 };
static unsigned extent(const char* label, unsigned style) {
    unsigned width = 0;
    while (*label) {
        const struct pn_boot_glyph* g = glyph((uint8_t)*label++);
        width += style == NORMAL ? g->advance : 7;
    }
    return width;
}
static unsigned text(Screen* s, const char* label, unsigned x, unsigned y, unsigned c,
                     unsigned style) {
    uint16_t ink = color(s, c);
    while (*label) {
        unsigned ch = (uint8_t)*label++;
        if (ch < 32 || ch > 126)
            ch = '?';
        if (style != NORMAL) {
            if (x + 7 > 316)
                break;
            for (unsigned i = 0; i < 11; ++i) {
                unsigned row = terminal[ch - 32][i];
                for (unsigned j = 0; j < 5; ++j)
                    if (row & (16u >> j)) {
                        volatile uint16_t* p = s->pixels + pnba_index(s->stride, x + j + 1, y + i);
                        *p = ink;
                        if (style == BOLD)
                            p[pnba_columns(s->stride) ? PNBA_HEIGHT : 1] = ink;
                    }
            }
            x += 7;
            continue;
        }
        const struct pn_boot_glyph* g = glyph(ch);
        if (x + g->advance > 316)
            break;
        for (unsigned i = 0; i < 13; i++)
            for (unsigned j = 0; j < g->width; j++)
                if (g->rows[i] & (128u >> j))
                    s->pixels[pnba_index(s->stride, x + g->bearing + j, y + i)] = ink;
        x += g->advance;
    }
    return x;
}
static void center(Screen* s, const char* label, unsigned y, unsigned c, unsigned style) {
    unsigned width = extent(label, style);
    if (width > 250 && style != NORMAL) {
        style = NORMAL;
        width = extent(label, style);
    }
    text(s, label, width < 300 ? (320 - width) / 2 : 10, y, c, style);
}
void pn_boot_hint(struct pnla_state* a, int visible) {
    if (!a->render.active)
        return;
    const struct pnla_ops* ops = a->ops;
    uint32_t mask = ops->lock(a->owner);
    ops->prepare(a->owner);
    if (visible)
        center(&a->render, "Hold [EE] for boot menu", 218, GREY, NORMAL);
    else
        rect(&a->render, 0, 218, 320, 13, BLACK);
    ops->publish(a->owner, a->render.pixels, a->render.stride, 218, 13);
    ops->unlock(a->owner, mask);
}
/* Restore the wordmark's antialiased edge on the blue background. */
static void logo(Screen* s) {
    unsigned x = 0, y = 15;
    for (unsigned i = 0; i < sizeof(pn_logo_runs); ++i) {
        unsigned token = pn_logo_runs[i], count = (token & 15u) + 1u;
        if (count == 16u)
            count += pn_logo_runs[++i];
        unsigned shade = pn_logo_gray[token >> 4];
        unsigned b = BLUE + (((shade & 31) * (32 - BLUE)) >> 5);
        uint16_t ink = color(s, (shade & 0xffe0) | b);
        while (count--) {
            s->pixels[pnba_index(s->stride, PNBA_LOGO_X + x, y)] = ink;
            if (++x == PNBA_LOGO_WIDTH) {
                x = 0;
                y++;
            }
        }
    }
}
static void frame(Screen* s, unsigned x, unsigned y, unsigned w, unsigned h) {
    rect(s, x, y, w, 1, INK);
    rect(s, x, y + h - 1, w, 1, INK);
    rect(s, x, y, 1, h, INK);
    rect(s, x + w - 1, y, 1, h, INK);
}
static void panel(Screen* s, const char* title, const char* detail) {
    if (s->stage != 0x4d454e55u) {
        rect(s, 0, 0, 320, 240, BLUE);
        logo(s);
    }
    s->stage = 0x4d454e55u;
    rect(s, 0, 210, 320, 30, BLUE);
    rect(s, 297, 65, 6, 139, SHADOW);
    rect(s, 29, 199, 268, 5, SHADOW);
    rect(s, 23, 60, 274, 139, PAPER);
    frame(s, 28, 66, 264, 128);
    frame(s, 30, 68, 260, 124);
    unsigned width = extent(title, BOLD) + 22;
    rect(s, (320 - width) / 2, 61, width, 14, PAPER);
    center(s, title, 62, INK, BOLD);
    unsigned split = 0;
    while (detail[split] && detail[split] != '\n')
        split++;
    if (detail[split] && split <= 35) {
        char title_line[36];
        for (unsigned i = 0; i < split; i++)
            title_line[i] = detail[i];
        title_line[split] = 0;
        center(s, title_line, 78, INK, CELL);
        center(s, detail + split + 1, 91, INK, CELL);
    } else if (extent(detail, CELL) <= 245)
        center(s, detail, 81, INK, CELL);
    else {
        char first[36];
        /* Break long prompts at the space nearest the middle. */
        unsigned n = 0;
        while (detail[n])
            ++n;
        n >>= 1;
        if (n > 35)
            n = 35;
        unsigned after = n;
        while (after < 35 && detail[after] != ' ')
            ++after;
        unsigned middle = n;
        while (n && detail[n] != ' ')
            --n;
        if (detail[after] == ' ' && (n == 0 || after - middle < middle - n))
            n = after;
        if (!n)
            n = 35;
        for (unsigned i = 0; i < n; i++)
            first[i] = detail[i];
        first[n] = 0;
        center(s, first, 82, INK, CELL);
        center(s, detail + n + (detail[n] == ' '), 97, INK, CELL);
    }
}
static void legend(Screen* s, unsigned x, const char* key, const char* action) {
    unsigned end = text(s, key, x, 216, GOLD, CELL);
    text(s, action, end + 2, 216, WHITE, CELL);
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
    unsigned fill = 0, acc = 0;
    for (unsigned i = 0; i < 25; ++i) {
        acc += done;
        if (acc >= size) {
            ++fill;
            acc -= size;
        }
    }
    /* Publish only when the displayed MiB counter or a bar cell changes. */
    unsigned tag = (phase << 16) | ((done >> 20) << 5) | fill;
    if (a->render.stage == tag)
        return;
    unsigned old = a->render.stage >> 16;
    Screen* s = &a->render;
    const struct pnla_ops* ops = a->ops;
    uint32_t mask = ops->lock(a->owner);
    ops->prepare(a->owner);
    if (old != phase) {
        rect(s, 0, 52, 320, 188, BLUE);
        panel(s,
              growing == 3   ? "Installing OS"
              : growing == 2 ? "Cloning Disk"
              : growing      ? "Expanding Disk"
                             : "Creating Disk",
              phase == 1 ? "Writing the new disk" : "Checking the new disk");
        center(s, "Keep the calculator on.", 216, GOLD, CELL);
        frame(s, 58, 116, 204, 18);
    }
    for (unsigned i = 0; i < 25; ++i)
        rect(s, 61 + 8 * i, 119, 6, 12, i < fill ? BLUE : TRACK);
    char amount[] = "00 / 00 MiB";
    decimal(amount, done >> 20);
    decimal(amount + 5, mib);
    rect(s, 114, 151, 92, 15, PAPER);
    center(s, amount, 153, INK, CELL);
    ops->publish(a->owner, s->pixels, s->stride, old != phase ? 0 : 119, old != phase ? 240 : 47);
    a->render.stage = tag;
    ops->unlock(a->owner, mask);
}
static unsigned key(const volatile uint16_t* k) {
    /* On is active low on the CM power controller, outside the keypad scan. */
    if (!(*(const volatile uint32_t*)0x900b0028u & 16u))
        return 10;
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
    if (k[2] & 8)
        return 11;
    return 0;
}
/* Touchpad-model matrix, relative to keypad row 0. Ignore modifiers and
 * unmapped keys, and wait for release to avoid a held key entering twice. */
static unsigned name_key(const volatile uint16_t* keys) {
    static const char rows[7][9] = {"     zy0", "xwv3uts1", "rqp6onm4", "lkj9ihg7",
                                    "fed cba ", "  -   5 ", "    2 8 "};
    unsigned k = key(keys);
    if (k == 10 || k == 8 || k == 7)
        return k;
    if (keys[5] & 512)
        return 127;
    for (unsigned row = 0; row < 7; row++) {
        unsigned bits = keys[row];
        for (unsigned col = 0; col < 8; col++)
            if ((bits & (1u << col)) && rows[row][col] != ' ')
                return rows[row][col];
    }
    return 0;
}
static int edit(struct pnla_state* a, const volatile uint16_t* keys, const char* title,
                const char* detail, char* stem) {
    Screen* s = &a->render;
    const struct pnla_ops* ops = a->ops;
    unsigned n = 0;
    while (n < PN_DISK_STEM && stem[n])
        n++;
    int first = 1;
    for (;;) {
        unsigned mask = ops->lock(a->owner);
        ops->prepare(a->owner);
        if (first) {
            rect(s, 0, 52, 320, 188, BLUE);
            panel(s, title, detail);
            frame(s, 55, 111, 210, 27);
            center(s, "Up to 24 characters", 153, INK, CELL);
            legend(s, 7, "[Del]", "Erase");
            legend(s, 86, "[Enter]", "Next");
            legend(s, 176, "[Esc]", "Back");
            legend(s, 251, "[On]", "Exit");
        }
        rect(s, 56, 112, 208, 25, WHITE);
        unsigned x = text(s, stem, 65, 119, INK, CELL);
        rect(s, x, 118, 2, 13, BLUE);
        ops->publish(a->owner, s->pixels, s->stride, first ? 0 : 112, first ? 240 : 25);
        ops->unlock(a->owner, mask);
        first = 0;
        while (name_key(keys)) {
        }
        unsigned k;
        do {
            k = name_key(keys);
        } while (!k);
        while (name_key(keys)) {
        }
        if (k == 10)
            return -1;
        if (k == 8)
            return 0;
        if (k == 7 && n)
            return 1;
        if (k == 127) {
            if (n)
                stem[--n] = 0;
        } else if (k >= 32 && n < PN_DISK_STEM) {
            stem[n++] = k;
            stem[n] = 0;
        }
    }
}

/* The outer frame and wordmark stay in place while changing focus. */
static void list_box(Screen* s, const char* title, const char* detail, const char* const* items,
                     unsigned count, unsigned focus, int boot, unsigned delay) {
    if (s->stage != 0x4d454e55u) {
        rect(s, 0, 0, 320, 240, BLUE);
        logo(s);
    }
    s->stage = 0x4d454e55u;
    rect(s, 0, 52, 320, 188, BLUE);
    rect(s, 14, 65, 302, 132, SHADOW);
    rect(s, 9, 60, 302, 132, PAPER);
    frame(s, 14, 66, 292, 120);
    frame(s, 16, 68, 288, 116);
    unsigned span = extent(title, BOLD) + 18u;
    if (span <= 280)
        rect(s, (320 - span) / 2, 61, span, 14, PAPER);
    center(s, title, 62, INK, BOLD);
    unsigned top = 76, rows = 7;
    if (!boot && count <= 6) {
        center(s, detail, 78, INK, CELL);
        rows = 6;
        top = 94;
    }
    if (count > rows && count <= 8 && boot == 0)
        rows = 8;
    unsigned line = rows == 8 ? 13 : 15;
    unsigned start = focus < rows ? 0 : focus + 1 - rows;
    unsigned shown = count - start < rows ? count - start : rows;
    if (!boot && shown < rows)
        top += (rows - shown) * line / 2;
    if (boot && shown < rows) {
        top += 4;
        line = 17;
    }
    for (unsigned i = 0; i < shown; i++) {
        unsigned k = start + i, y = top + i * line;
        int highlight = k == focus;
        if (highlight)
            rect(s, 20, y, 280, line, BLUE);
        unsigned x = 24;
        if (!boot && k < 9) {
            char n[] = "[1]";
            n[1] += k;
            text(s, n, x, y + 2, highlight ? GOLD : BLUE, CELL);
            x += 28;
        }
        const char* item = items[k];
        char short_name[40];
        if (boot && extent(item, CELL) > 39 * 7) {
            unsigned n = 0, at = 0;
            while (item[n]) {
                if (item[n] == '[')
                    at = n;
                n++;
            }
            if (at && n - at < 34) {
                unsigned len = 35 - (n - at);
                for (unsigned j = 0; j < len; ++j)
                    short_name[j] = item[j];
                for (unsigned j = 0; j < 4; ++j)
                    short_name[len + j] = "... "[j];
                for (unsigned j = at; j <= n; ++j)
                    short_name[len + 4 + j - at] = item[j];
                item = short_name;
            }
        }
        text(s, item, x, y + 2, highlight ? WHITE : INK, CELL);
    }
    if (boot) {
        if (delay) {
            char line1[] = "Booting in 00s - Any key to stop";
            decimal(line1 + 11, delay);
            center(s, line1, 201, GOLD, CELL);
        } else
            center(s, "[Tab] Next   [Shift]+[Tab] Previous", 201, WHITE, CELL);
        legend(s, 6, "[Enter]", "Boot");
        legend(s, 94, "[Menu]", "Options");
        legend(s, 194, "[Scratchpad]", "Setup");
    } else {
        center(s, count > 6 ? detail : "[Tab] Next   [Shift]+[Tab] Previous", 200, WHITE, CELL);
        legend(s, 28, "[Enter]", "Select");
        legend(s, 142, "[Esc]", "Back");
        legend(s, 233, "[On]", "Exit");
    }
}
static void modal(Screen* s, const char* title, const char* detail, int yes) {
    rect(s, 0, 52, 320, 188, BLUE);
    rect(s, 16, 69, 296, 114, SHADOW);
    rect(s, 12, 65, 296, 114, PAPER);
    frame(s, 16, 69, 288, 106);
    center(s, title, 79, INK, BOLD);
    unsigned row = 0;
    while (*detail && row < 3) {
        char line[40];
        unsigned n = 0, last = 0;
        while (detail[n] && detail[n] != '\n' && n < 39) {
            if (detail[n] == ' ')
                last = n;
            n++;
        }
        if (n == 39 && detail[n] && detail[n] != '\n' && last)
            n = last;
        for (unsigned i = 0; i < n; i++)
            line[i] = detail[i];
        line[n] = 0;
        center(s, line, 100 + 14 * row, INK, CELL);
        detail += n;
        while (*detail == ' ' || *detail == '\n')
            detail++;
        row++;
    }
    rect(s, yes ? 88 : 180, 148, 54, 17, BLUE);
    text(s, "[Yes]", 97, 151, yes ? WHITE : INK, CELL);
    text(s, "[No]", 193, 151, yes ? INK : WHITE, CELL);
    center(s, "[Y] Yes    [N] No    [Esc] Cancel", 207, GOLD, CELL);
}
/* Named events are above all numeric hotkeys. Only the touchpad needs a
 * syscall on Touchpad-model machines; the other keys are matrix inputs. */
enum event { ACCEPT = 20, BACK, EXIT, NEXT, PREV, CONTEXT, SETTINGS, YES, NO, LEFT, RIGHT, OTHER };
static unsigned event_key(const volatile uint16_t* matrix) {
    /* A press can begin between the named-key test and the fallback
     * "any key" test. Sample each row once so it cannot become OTHER
     * and get discarded by the release wait. */
    uint16_t keys[8];
    for (unsigned row = 0; row < 8; ++row)
        keys[row] = matrix[row];
    unsigned c = key(keys);
    if (c == 10)
        return EXIT;
    if (c == 8)
        return BACK;
    if (c == 7)
        return ACCEPT;
    if (c == 6)
        return NEXT;
    if (c == 9)
        return PREV;
    if (c == 11)
        return 6;
    if (c)
        return c;
    if (keys[6] & 32)
        return CONTEXT;
    if (keys[5] & 1024)
        return SETTINGS;
    if (keys[0] & 64)
        return YES;
    if (keys[2] & 32)
        return NO;
    if (keys[7] & 64)
        return LEFT;
    if (keys[7] & 4)
        return RIGHT;
    if (keys[7] & 1)
        return PREV;
    if (keys[7] & 16)
        return NEXT;
    if (keys[3] & 128)
        return 7;
    if (keys[6] & 64)
        return 8;
    if (keys[3] & 8)
        return 9;
    for (unsigned i = 0; i < 8; i++)
        if (keys[i] & (i == 7 ? 0x4ffu : 0x7ffu))
            return OTHER;
    return 0;
}
extern int pn_touchpad_read(unsigned, unsigned, void*);
static unsigned arrow(void) {
    uint8_t report[12] = {0};
    if (!pn_touchpad_read(0, 10, report) || !report[10])
        return 0;
    unsigned x = report[2] * 256u + report[3];
    /* Extremes of the 2328-unit touchpad. A centre click never confirms. */
    return x < 776u ? LEFT : x > 1552u ? RIGHT : 0;
}
static int ask(struct pnla_state* a, const volatile uint16_t* keys, const char* title,
               const char* detail) {
    const struct pnla_ops* ops = a->ops;
    unsigned yes = 0;
    int held = 1;
    unsigned down = 0;
    for (;;) {
        uint32_t lock = ops->lock(a->owner);
        ops->prepare(a->owner);
        modal(&a->render, title, detail, yes);
        ops->publish(a->owner, a->render.pixels, a->render.stride, 0, 240);
        ops->unlock(a->owner, lock);
        unsigned tick = ops->ticks(a->owner);
        for (;;) {
            unsigned c = event_key(keys);
            unsigned now = ops->ticks(a->owner);
            if (!c && ((tick - now) & 65535u) >= 512) {
                down = arrow();
                tick = now;
            }
            if (!c)
                c = down;
            if (!c) {
                held = 0;
                continue;
            }
            if (held)
                continue;
            held = 1;
            if (c == EXIT)
                return -1;
            if (c == BACK || c == NO)
                return 0;
            if (c == YES)
                return 1;
            if (c == ACCEPT)
                return yes ? 1 : 2;
            if (c == LEFT || c == RIGHT || c == NEXT || c == PREV) {
                yes ^= 1;
                break;
            }
        }
    }
}
int pn_disk_menu(struct pnla_state* a, const volatile uint16_t* keys, const char* title,
                 const char* detail, const char* const* items, unsigned count,
                 struct pn_disk_progress* ui) {
    if (!a || !a->render.active || !keys || !ui || count > 33)
        return -1;
    if (!count)
        return ui->edit_name ? edit(a, keys, title, detail, ui->edit_name) : -1;
    if (ui->mode == PN_MENU_CONFIRM)
        return ask(a, keys, title, detail);
    int boot = ui->mode == PN_MENU_BOOT;
    int simple = !boot && count == 1;
    const struct pnla_ops* ops = a->ops;
    unsigned cursor = boot && ui->cursor < count ? ui->cursor : 0;
    while (event_key(keys)) {
    }
    unsigned seconds = boot && cursor + 1 < count ? ui->countdown : 0;
    uint32_t elapsed = 0;
    for (;;) {
        uint32_t mask = ops->lock(a->owner);
        ops->prepare(a->owner);
        Screen* s = &a->render;
        if (simple) {
            rect(s, 0, 52, 320, 188, BLUE);
            panel(s, title, detail);
            rect(s, 44, 134, 232, 19, BLUE);
            center(s, items[0], 138, WHITE, CELL);
            center(s, "[Enter] Select    [Esc] Back", 216, GOLD, CELL);
        } else
            list_box(s, title, detail, items, count, cursor, boot, seconds);
        ops->publish(a->owner, s->pixels, s->stride, 0, 240);
        ops->unlock(a->owner, mask);
        uint32_t prev = ops->ticks(a->owner);
        unsigned c;
        while (!(c = event_key(keys))) {
            if (!seconds)
                continue;
            unsigned now = ops->ticks(a->owner);
            elapsed += (prev - now) & 65535u;
            prev = now;
            if (elapsed >= 32768u) {
                elapsed -= 32768u;
                if (!--seconds)
                    return cursor + 1;
                break;
            }
        }
        if (!c)
            continue;
        seconds = 0;
        while (event_key(keys)) {
        }
        if (c == EXIT)
            return -1;
        if (c == BACK)
            return 0;
        if (c == ACCEPT)
            return cursor + 1;
        if (boot && (c == CONTEXT || c == SETTINGS)) {
            ui->cursor = cursor;
            return c == CONTEXT ? PN_MENU_OPTIONS : PN_MENU_GLOBAL;
        }
        if (c == PREV || c == LEFT)
            cursor = cursor ? cursor - 1 : count - 1;
        else if (c == NEXT || c == RIGHT)
            cursor = cursor + 1 < count ? cursor + 1 : 0;
        else if (c <= count && c <= 9)
            cursor = c - 1;
    }
}
