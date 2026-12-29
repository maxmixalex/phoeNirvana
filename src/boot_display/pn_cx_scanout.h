/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_SCANOUT_H
#define PN_CX_SCANOUT_H
#include <stdint.h>

/* The owner supplies mapped addresses and serializes access with its LCD
 * dispatcher. No resident frame or allocator is required by this adapter. */
enum pncx_pixels {
    PNCX_ROWS,    /* y * 320 + x */
    PNCX_COLUMNS, /* x * 240 + y */
    PNCX_ROTATED  /* x * 240 + 239 - y */
};

struct pncx_scanout {
    volatile uint32_t* lcd;
    volatile uint16_t* pixels;
    uint32_t base, control, stride;
    uint32_t previous, compares;
};

struct pncx_rect {
    unsigned x, y, width, height;
};

/* Read the live geometry in one place, including the W panel clock count. */
uint32_t pncx_stride(const volatile uint32_t* lcd);

/* Full rows from the guest display task. The ARM owner compares in
 * physical scan order for both row- and column-scanned panels. */
int pncx_present_ui(const struct pncx_scanout* out, const uint16_t* src, int clean_required);

/* Copy only this rectangle of an RGB565 320 x 240 surface, or publish
 * in place for matching source and scanout layout. Set cached only on
 * cacheable ARM mappings. The caller owns both complete surfaces. */
int pncx_present(const struct pncx_scanout* out, const uint16_t* src, enum pncx_pixels order,
                 struct pncx_rect area, int cached);
/* A zero-initialized owner starts here. Draw the first complete guest
 * frame off screen, then queue the new scanout. Source and destination
 * may coincide for a directly rendered native surface. */
int pncx_first_frame(struct pncx_scanout* out, volatile uint32_t* lcd,
                     volatile uint16_t* boot_alias, uint32_t physical, volatile uint16_t* alias,
                     const uint16_t* src, enum pncx_pixels order, int cached);
/* Called by the LCD dispatcher before it acknowledges VCOMP. Returns the
 * old physical frame once it is safe to reclaim, zero while waiting. It
 * acknowledges only VCOMP and only for the initial handoff. */
uint32_t pncx_vcomp(struct pncx_scanout* out);
/* Update the PL111's 32 x 32, MSB-first 2bpp tile and logical origin.
 * A null tile moves the cursor without uploading. Palette, visibility
 * and cursor size remain under the original guest driver. */
int pncx_cursor(const struct pncx_scanout* out, int x, int y, const uint8_t* tile,
                enum pncx_pixels order);
/* A shape request changes only the selected tile, even when invisible. */
int pncx_cursor_shape(const struct pncx_scanout* out, const uint8_t* tile, enum pncx_pixels order);
/* Capture these scalars together from the guest display owner. The caller
 * supplies the selected 256-byte tile for first use or a tile/palette change.
 * A move may reuse the last uploaded tile. Supports both first-generation scans. */
struct pncx_cx2_pointer {
    uint32_t control, config, xy, clip, palette[2];
};
int pncx_cx2_cursor(const struct pncx_scanout* out, const struct pncx_cx2_pointer* pointer,
                    const uint8_t* tile);
#endif
