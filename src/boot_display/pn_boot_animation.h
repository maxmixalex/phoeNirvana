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

/* The loading resource is a decoded 320 x 240 row surface. Write it only
 * to scanout. Keep the logo, live rail and caption in the dim middle band,
 * leaving the guest's own zero-initialized UI buffer untouched. */
#define PNBA_CLOCK_CENTER ((120u<<16)|160u)
#define PNBA_CLOCK_PARK ((164u<<16)|153u)
#if defined(PNBA_COMPACT) && defined(__arm__)
#define PNBA_BOOT_INLINE static inline __attribute__((target("thumb")))
#else
#define PNBA_BOOT_INLINE static inline
#endif
#if defined(__arm__)
/* The VCOMP owner may hand off the frame between a tick and a cursor
 * request. Recheck ownership after entering the critical section. */
static inline uint32_t pnba_lock(void) {
    uint32_t old,masked;
    __asm__ volatile("mrs %0,cpsr\norr %1,%0,#0xc0\nmsr cpsr_c,%1"
                     : "=&r"(old), "=&r"(masked)::"memory");
    return old;
}
static inline void pnba_unlock(uint32_t old) {
    __asm__ volatile("msr cpsr_c,%0" ::"r"(old) : "memory");
}
#endif

/* Keep the OS's logical position intact. Display owners call this only
 * during boot. A real move supersedes a parked clock on either panel. */
PNBA_BOOT_INLINE uint32_t pnba_clock_xy(unsigned stride,uint32_t pos) {
    return pnba_columns(stride)?(pos>>16|pos<<16):pos;
}
PNBA_BOOT_INLINE void pnba_park_clock(volatile uint32_t *xy,unsigned stride,uint32_t *parked) {
    if(*xy==pnba_clock_xy(stride,PNBA_CLOCK_CENTER)) {
        *xy=pnba_clock_xy(stride,PNBA_CLOCK_PARK);
        *parked=1;
    }
}
/* Preserve the CM compact image layout when sharing the release check. */
PNBA_BOOT_INLINE __attribute__((always_inline))
void pnba_release_clock(volatile uint32_t *xy,unsigned stride,uint32_t parked) {
    if(parked && *xy==pnba_clock_xy(stride,PNBA_CLOCK_PARK))
        *xy=pnba_clock_xy(stride,PNBA_CLOCK_CENTER);
}

typedef uint32_t pnba_pair __attribute__((may_alias));
PNBA_BOOT_INLINE int pnba_blank(const void *src) {
    const volatile pnba_pair *p=src;
    for(unsigned i=0;i<PNBA_WIDTH*PNBA_HEIGHT/2u;i+=4u)
        if(p[i]|p[i+1]|p[i+2]|p[i+3])return 0;
    return 1;
}
PNBA_BOOT_INLINE void pnba_plate(volatile void *dst,const void *src,unsigned stride,unsigned swap) {
    const pnba_pair *plate=src;
    volatile pnba_pair *rows=dst;
    volatile uint16_t *columns=dst;
    unsigned offset=0;
    for(unsigned i=0;i<PNBA_WIDTH*PNBA_HEIGHT/2u;i++) {
        uint32_t v=plate[i];
        unsigned dim=i>=45u*160u && i<156u*160u;
        if(dim)v=(v>>2)&0x39e739e7u;
        if(swap)v=((v&0x001f001fu)<<11)|((v&0xf800f800u)>>11)|(v&0x07e007e0u);
        if(stride==PNBA_HEIGHT) {
            volatile uint16_t *d=columns+offset;
            /* Next logical pair, wrapping to row y+1 at column 320. */
            offset+=2u*PNBA_HEIGHT;
            if(offset>=PNBA_WIDTH*PNBA_HEIGHT)offset-=PNBA_WIDTH*PNBA_HEIGHT-1u;
            if(dim && (*d|d[PNBA_HEIGHT]))continue;
            *d=(uint16_t)v;
            d[PNBA_HEIGHT]=(uint16_t)(v>>16);
        } else if(!dim || !rows[i])rows[i]=v;
    }
}
#undef PNBA_BOOT_INLINE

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
