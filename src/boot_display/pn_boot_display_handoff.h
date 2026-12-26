/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_DISPLAY_HANDOFF_H
#define PN_BOOT_DISPLAY_HANDOFF_H
#include <stdint.h>
#define PNDA_FRAME_BYTES 153600u
#ifdef PN_CX64_LCD
/* 40 MiB output below, 16 MiB input above. Free after LCD takeover. */
#define PNDA_DECODER_FRAME 0x12810000u
#else
#define PNDA_DECODER_FRAME 0x11810000u
#define PNDA_NATIVE_CODE 0x116d5000u
#define PNDA_NATIVE_CODE_END 0x116d6800u
#define PNDA_NATIVE_FRAME 0x116d6800u
#define PNDA_NATIVE_FRAME_END 0x116fc000u
#define PNDA_ABI 2u
_Static_assert(PNDA_NATIVE_FRAME+PNDA_FRAME_BYTES==PNDA_NATIVE_FRAME_END,"temporary frame extent");
enum pnda_phase { PNDA_COLD=0, PNDA_TEMPORARY=1, PNDA_LCD_CALL=2,
                  PNDA_NATIVE=3, PNDA_RELEASED=4 };
struct pnda_native_state {
    uint32_t phase,frame,control,last_tick,updates,io_calls;
    uint32_t takeover_count,release_count,temporary_cleared,reason;
    uint32_t timing[4],vcomp_updates;
    uint32_t blank_copies,blank_redraws,content_handoffs,copy_refusals;
    uint32_t animation_frame; /* Separate timeline phase from actual redraw count. */
};
/* Called only after complete decode/hash verification with MMU/cache off.
 * This adopts the powered decoder display into an already reserved extent.
 * The native dispatcher subsequently relinquishes it before native LCD work. */
/* clock packs the last whole-frame down-counter value in bits31:16 and the
 * current animation phase in bits15:0. The decoder and native module are paired. */
int pnna_take(uint32_t decoder_frame,uint32_t control,uint32_t abi,uint32_t clock);
void pnna_tick(void);
int pnna_error(uint32_t error);
int pnna_before_copy(void *,const void *,uint32_t);
#endif /* CM native decoder handoff */
#endif
