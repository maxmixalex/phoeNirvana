/* SPDX-License-Identifier: MIT */
#include "pn_cx_scanout.h"
#include "pn_legacy_lcd_context.h"

#define WIDTH 320u
#define HEIGHT 240u
#define BYTES (WIDTH * HEIGHT * 2u)
#define CUR_CTRL (0xc00u / 4u)
#define CUR_CFG (0xc04u / 4u)
#define CUR_XY (0xc10u / 4u)
#define CUR_CLIP (0xc14u / 4u)
#define CUR_RAM (0x800u / 4u)

static void drain(void) {
#if defined(__arm__)
    uint32_t z = 0;
    __asm__ volatile("mcr p15,0,%0,c7,c10,4" ::"r"(z) : "memory");
#endif
}

static void clean(const volatile uint16_t* start, unsigned count) {
#if defined(__arm__)
    uintptr_t end = (uintptr_t)(start + count);
    for (uintptr_t p = (uintptr_t)start & ~(uintptr_t)31; p < end; p += 32)
        __asm__ volatile("mcr p15,0,%0,c7,c10,1" ::"r"(p) : "memory");
#else
    (void)start;
    (void)count;
#endif
}

static int mapped(const volatile void* alias) {
    return alias && !((uintptr_t)alias & 1u) && (uintptr_t)alias <= UINTPTR_MAX - BYTES;
}

static int valid_base(uint32_t p) {
    return !(p & 7u) && p >= 0x10000000u && p <= 0x14000000u - BYTES;
}

uint32_t pncx_stride(const volatile uint32_t* lcd) {
    return pn_lcd_stride(lcd[0], lcd[1], lcd[2]);
}

static int live(const struct pncx_scanout* s) {
    if (!s || !s->lcd || !mapped(s->pixels) || !valid_base(s->base) || !s->stride)
        return 0;
    volatile uint32_t* r = s->lcd;
    /* VCOMP interrupt timing does not affect physical pixel storage. */
    return r[4] == s->base && (r[6] & ~0x3000u) == s->control && pncx_stride(r) == s->stride;
}

static int bind_current(struct pncx_scanout* s, volatile uint32_t* r, volatile uint16_t* alias) {
    if (!s || !r || ((uintptr_t)r & 3u) || !mapped(alias))
        return 0;
    struct pncx_scanout frame = {r, alias, r[4], r[6] & ~0x3000u, pncx_stride(r), 0, 0};
    if ((frame.control & 0xebfu) != 0x82du || !live(&frame))
        return 0;
    *s = frame;
    return 1;
}

static uint16_t color(uint16_t pixel, unsigned swap) {
    if (!swap)
        return pixel;
    return (uint16_t)((pixel & 0x07e0u) | ((pixel & 31u) << 11) | (pixel >> 11));
}

static void span(volatile uint16_t* to, const uint16_t* from, int step, unsigned count,
                 unsigned swap) {
    /* Strides are signed so the rotated guest can present its 240-pixel
     * runs in reverse order without first rotating a complete image. */
    if (step == 1 && !swap) {
        for (unsigned i = 0; i < count; ++i)
            to[i] = from[i];
    } else {
        for (unsigned i = 0; i < count; ++i)
            to[i] = color(from[(int)i * step], swap);
    }
}

/* CX II scanout is row-major even when its timing is 240 x 320.  Group
 * four adjacent source columns and two rows, publishing one aligned word
 * per destination column. This avoids revisiting every source cache line
 * for each successive column. No temporary image or padding writes. */
typedef uint32_t pair32 __attribute__((may_alias));
static void transpose(volatile uint16_t* dst, const uint16_t* src, struct pncx_rect a, int cached) {
    unsigned limit = a.x + a.width;
    for (unsigned x = a.x; x < limit; x += 4) {
        const pair32* in = (const pair32*)(src + a.y * WIDTH + x);
        volatile pair32* out = (volatile pair32*)(dst + x * HEIGHT + a.y);
        for (unsigned y = 0; y < a.height; y += 2) {
            uint32_t ab = in[0], cd = in[1], ef = in[WIDTH / 2], gh = in[WIDTH / 2 + 1];
            out[0] = (ab & 65535u) | (ef << 16);
            out[HEIGHT / 2] = (ab >> 16) | (ef & 0xffff0000u);
            out[HEIGHT] = (cd & 65535u) | (gh << 16);
            out[HEIGHT * 3 / 2] = (cd >> 16) | (gh & 0xffff0000u);
            if (y + 2 < a.height)
                in += WIDTH;
            ++out;
        }
        if (cached)
            for (unsigned i = 0; i < 4; ++i)
                clean(dst + (x + i) * HEIGHT + a.y, a.height);
    }
    drain();
}

static int present(const struct pncx_scanout* s, const uint16_t* src, enum pncx_pixels order,
                   struct pncx_rect a, int cached) {
    if (!mapped(src) || (unsigned)order > PNCX_ROTATED || a.x >= WIDTH || a.y >= HEIGHT ||
        !a.width || !a.height || a.width > WIDTH - a.x || a.height > HEIGHT - a.y)
        return 0;
    int columns = s->stride == HEIGHT;
    unsigned swap = !(s->control & 0x100u);
    uintptr_t dst = (uintptr_t)s->pixels, from = (uintptr_t)src;
    int same = dst == from && !swap && order == (columns ? PNCX_COLUMNS : PNCX_ROWS);
    if (!same && dst < from + BYTES && from < dst + BYTES)
        return 0;
    if (same && (!cached || (a.width == WIDTH && a.height == HEIGHT))) {
        if (cached)
            clean(s->pixels, WIDTH * HEIGHT);
        drain();
        return 1;
    }
    if (columns && order == PNCX_ROWS && !swap && !((dst | from | a.width) & 3u) &&
        !((a.x | a.y | a.height) & 1u)) {
        transpose(s->pixels, src, a, cached);
        return 1;
    }
    const int dx = order == PNCX_ROWS ? 1 : HEIGHT;
    const int dy = order == PNCX_ROWS ? (int)WIDTH : (order == PNCX_COLUMNS ? 1 : -1);
    const uint16_t* origin = src + (order == PNCX_ROTATED ? HEIGHT - 1 : 0);
    unsigned n = columns ? a.width : a.height;
    unsigned count = columns ? a.height : a.width;
    unsigned offset = columns ? a.x * HEIGHT + a.y : a.y * WIDTH + a.x;
    for (unsigned i = 0; i < n; ++i) {
        volatile uint16_t* line = s->pixels + offset + i * s->stride;
        if (!same) {
            unsigned x = columns ? a.x + i : a.x;
            unsigned y = columns ? a.y : a.y + i;
            span(line, origin + (int)x * dx + (int)y * dy, columns ? dy : dx, count, swap);
        }
        if (cached)
            clean(line, count);
    }
    drain();
    return 1;
}

int pncx_present(const struct pncx_scanout* s, const uint16_t* src, enum pncx_pixels order,
                 struct pncx_rect a, int cached) {
    return live(s) && present(s, src, order, a, cached);
}

#ifdef PN_CX_DISPLAY_OWNER
extern void pn_cx_present_rgb(volatile uint16_t* dst, const uint16_t* src, uint32_t stride);

int pncx_present_ui(const struct pncx_scanout* s, const uint16_t* src, int clean_required) {
    if (!live(s) || !mapped(src))
        return 0;
    uintptr_t dst = (uintptr_t)s->pixels, from = (uintptr_t)src;
    unsigned swap = !(s->control & 0x100u);
    if (dst < from + BYTES && from < dst + BYTES) {
        if (dst != from || s->stride != WIDTH || swap)
            return 0;
    } else if (!swap && !((dst | from) & 3u)) {
        pn_cx_present_rgb(s->pixels, src, s->stride);
    } else if (s->stride == WIDTH) {
        span(s->pixels, src, 1, WIDTH * HEIGHT, swap);
    } else {
        for (unsigned x = 0; x < WIDTH; ++x)
            span(s->pixels + x * HEIGHT, src + x, WIDTH, HEIGHT, swap);
    }
    if (clean_required)
        clean(s->pixels, WIDTH * HEIGHT);
    drain();
    return 1;
}
#endif

#define VCOMP 8u
int pncx_first_frame(struct pncx_scanout* s, volatile uint32_t* r, volatile uint16_t* old,
                     uint32_t base, volatile uint16_t* alias, const uint16_t* src,
                     enum pncx_pixels order, int cached) {
    struct pncx_scanout before;
    if (!s || s->previous || !valid_base(base) || !mapped(alias) || !bind_current(&before, r, old))
        return 0;
    if ((base < before.base + BYTES && before.base < base + BYTES) ||
        ((uintptr_t)alias < (uintptr_t)old + BYTES && (uintptr_t)old < (uintptr_t)alias + BYTES))
        return 0;
    struct pncx_scanout next = before;
    next.pixels = alias;
    next.base = base;
    next.previous = before.base;
    /* Compare can be at either end of active video. A second edge proves
     * a full frame boundary has elapsed regardless of the old configuration. */
    next.compares = 2;
    if (!present(&next, src, order, (struct pncx_rect){0, 0, WIDTH, HEIGHT}, cached) ||
        !live(&before))
        return 0;
    *s = next;
    r[4] = base;
    r[5] = base;
    drain();
    r[10] = VCOMP; /* clear only stale compares after both bases are queued */
    drain();
    return live(s);
}

uint32_t pncx_vcomp(struct pncx_scanout* s) {
    if (!s || !s->previous || !s->compares || !live(s) || !(s->lcd[8] & VCOMP))
        return 0;
    s->lcd[10] = VCOMP;
    drain();
    if (--s->compares)
        return 0;
    uint32_t previous = s->previous;
    s->previous = 0;
    return previous;
}

static unsigned tile_index(enum pncx_pixels order, unsigned x, unsigned y) {
    if (order == PNCX_ROWS)
        return y * 32 + x;
    return x * 32 + (order == PNCX_COLUMNS ? y : 31u - y);
}

static int cursor(const struct pncx_scanout* s, int x, int y, const uint8_t* tile,
                  enum pncx_pixels order, int move) {
    if (!live(s) || x <= -32 || y <= -32 || x >= (int)WIDTH || y >= (int)HEIGHT ||
        (unsigned)order > PNCX_ROTATED || (s->lcd[CUR_CFG] & 1u))
        return 0;
    volatile uint32_t* r = s->lcd;
    int columns = s->stride == HEIGHT;
    uint32_t ctl = r[CUR_CTRL];
    if (tile) {
        /* Upload to a non-scanned bank. Assemble full words for MMIO. */
        unsigned bank = ((ctl >> 4) + 1) & 3u;
        volatile uint32_t* ram = r + CUR_RAM + bank * 64u;
        for (unsigned i = 0; i < 64; ++i) {
            uint32_t pixels = 0;
            for (unsigned k = 0; k < 16; ++k) {
                unsigned u = (i & 1u) * 16 + k, v = i >> 1;
                unsigned p = tile_index(order, columns ? v : u, columns ? u : v);
                unsigned value = (tile[p / 4u] >> (6u - 2u * (p & 3u))) & 3u;
                pixels |= value << ((k ^ 3u) * 2u);
            }
            ram[i] = pixels;
        }
        drain();
        ctl = (ctl & ~0x30u) | (bank << 4);
    }
    if (move) {
        int u = columns ? y : x, v = columns ? x : y;
        r[CUR_CLIP] = (u < 0 ? (unsigned)-u : 0u) | (v < 0 ? (unsigned)-v << 8 : 0u);
        r[CUR_XY] = (u < 0 ? 0u : (unsigned)u) | (v < 0 ? 0u : (unsigned)v << 16);
    }
    if (tile)
        r[CUR_CTRL] = ctl;
    drain();
    return 1;
}

int pncx_cursor(const struct pncx_scanout* s, int x, int y, const uint8_t* tile,
                enum pncx_pixels order) {
    return cursor(s, x, y, tile, order, 1);
}

int pncx_cursor_shape(const struct pncx_scanout* s, const uint8_t* tile, enum pncx_pixels order) {
    return tile && cursor(s, 0, 0, tile, order, 0);
}

/* CX II stores 32-pixel cursor tiles with (u,v) increasing up and right.
 * A HW-W CX instead scans down and right. Clip at the logical screen edges
 * before handing the tile to the hardware. A null tile only moves a cursor. */
int pncx_cx2_cursor(const struct pncx_scanout* s, const struct pncx_cx2_pointer* p,
                    const uint8_t* tile) {
    if (!p || !live(s) || s->stride != HEIGHT)
        return 0;
    volatile uint32_t* r = s->lcd;
    unsigned u = p->xy & 4095u, v = (p->xy >> 16) & 4095u;
    unsigned cu = p->clip & 63u, cv = (p->clip >> 8) & 63u;
    if (!(p->control & 1u) || u >= HEIGHT || v >= WIDTH || cu >= 32 || cv >= 32) {
        r[CUR_CTRL] &= ~1u;
        drain();
        return 1;
    }
    /* The supported guest clips only when its origin is pinned to an edge. */
    if ((p->config & 1u) || (cu && u) || (cv && v))
        return 0;
    int x = (int)v - (int)cv;
    int y = (int)(HEIGHT - 32u) - (int)u + (int)cu;
    if (tile) {
        r[CUR_CFG] = p->config & 2u;
        r[0xc08 / 4] = p->palette[0];
        r[0xc0c / 4] = p->palette[1];
    }
    if (!pncx_cursor(s, x, y, tile, PNCX_ROTATED))
        return 0;
    if (!(r[CUR_CTRL] & 1u)) {
        r[CUR_CTRL] |= 1u;
        drain();
    }
    return 1;
}
