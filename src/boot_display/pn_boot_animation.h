/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_ANIMATION_H
#define PN_BOOT_ANIMATION_H
#include <stdint.h>
#include <stddef.h>

#define PNBA_WIDTH 320u
#define PNBA_HEIGHT 240u
#define PNBA_BAR_X 79u
#define PNBA_BAR_Y 120u
#define PNBA_BAR_WIDTH 160u
#define PNBA_BAR_HEIGHT 7u
#define PNBA_TEXT_Y 134u
#define PNBA_TEXT_HEIGHT 13u
#define PNBA_DIRTY_BAR 1u
#define PNBA_DIRTY_TEXT 2u
#define PNBA_FRAME_TICKS 1638u /* Project cadence; native OS scheduling is not inferred from LDF. */
#define PNBA_FRAMES 44u
#define PNBA_OWNER_LAUNCHER 1u
#define PNBA_OWNER_DECODER 2u
#define PNBA_OWNER_RUNTIME 3u
#define PNBA_RGB565 0u
#define PNBA_BGR565 1u

/* A pitch of exactly 240 means packed columns on W displays.
 * All other accepted pitches are in physical row-major pixels. */
static inline unsigned pnba_columns(uint32_t stride) {
#if defined(PNBA_COMPACT) || (defined(PN_LAUNCH_CM31_SERVICE) && !defined(PN_UNIFIED))
    (void)stride;
    return 0;
#else
    return stride==PNBA_HEIGHT;
#endif
}
static inline uint32_t pnba_index(uint32_t stride,uint32_t x,uint32_t y) {
    return pnba_columns(stride)?x*PNBA_HEIGHT+y:y*stride+x;
}
static inline uint32_t pnba_storage_width(uint32_t stride) {
    return pnba_columns(stride)?PNBA_WIDTH:stride;
}

enum pnba_stage {
    PNBA_STAGE_NONE=0,
#define PN_BOOT_STAGE(name, text) PNBA_STAGE_##name,
#include "pn_boot_stages.def"
#undef PN_BOOT_STAGE
    PNBA_STAGE_END
};
#define PNBA_STAGE_COUNT (PNBA_STAGE_END-1u)

/* Caller owns the framebuffer and its synchronization. No allocation, MMIO,
 * sleeps, callbacks or permanent task. The state belongs to that same owner.
 * Unknown formats and short/overflowing extents are rejected before any write. */
struct pnba_state {
    volatile uint16_t *pixels;
    uint32_t stride, owner, format, active;
    uint32_t last_tick, frame, stage, error, updates;
};
/* The owner has verified a full physical framebuffer. */
int pnba_logo(volatile uint16_t *, uint32_t);
static inline unsigned pnba_native_stage(unsigned phase) {
    static const uint8_t stages[]={0,PNBA_STAGE_MOUNT_FILES,PNBA_STAGE_CHECK_SAVES,
        PNBA_STAGE_CHECK_SAVES,PNBA_STAGE_CHECK_SAVES,PNBA_STAGE_DOCUMENTS,
        PNBA_STAGE_NEST,0,PNBA_STAGE_HOME};
    return phase<sizeof(stages)?stages[phase]:0;
}
int pnba_begin(struct pnba_state *, volatile uint16_t *, size_t pixel_count,
               uint32_t stride, uint32_t format, uint32_t owner, uint32_t tick);
/* Returns a dirty-row mask (zero means no draw). Optional private boot glyphs
 * are rendered only when a real stage changes, never on an animation tick. */
int pnba_step(struct pnba_state *, uint32_t owner, uint32_t tick,
              uint32_t stage, uint32_t done, uint32_t total);
int pnba_error(struct pnba_state *, uint32_t owner, uint32_t error);
#ifdef PN_CX_RETAINED
void pnba_mount_line(struct pnba_state *, uint32_t count, uint32_t renewals);
#endif
void pnba_release(struct pnba_state *, uint32_t owner);
/* Advance a bounded animation clock by all elapsed whole frames and retain
 * its fractional ticks. The 16-bit down-counter must be sampled at intervals
 * shorter than its two-second wrap; no software clock can recover missed wraps.
 * The caller keeps frame in [0, PNBA_FRAMES), and owns both state words. */
unsigned pnba_advance(uint32_t *last_tick, uint32_t *frame, uint32_t tick);
/* Shared row-local renderer for verified display owners. The caller must
 * validate its framebuffer extent, stride and format before calling, and
 * owns cache synchronization. Sequence is reduced to our 44-frame cycle. */
void pnba_pulse(volatile uint16_t *, uint32_t stride, uint32_t format,
                uint32_t sequence);
#ifdef PN_BOOT_FONT_HEADER
/* Owner has already verified the active screen and its bounds. */
int pnba_caption(volatile uint16_t *pixels, uint32_t stride, uint32_t stage);
#endif
#endif
