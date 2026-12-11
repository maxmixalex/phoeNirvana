/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_DISPLAY_HANDOFF_H
#define PN_BOOT_DISPLAY_HANDOFF_H
#include <stdint.h>
#define PNDA_FRAME_BYTES 153600u
#define PNDA_DECODER_FRAME 0x11810000u
#define PNDA_NATIVE_CODE 0x116d5000u
#define PNDA_NATIVE_CODE_END 0x116d6800u
#define PNDA_NATIVE_FRAME 0x116d6800u
#define PNDA_NATIVE_FRAME_END 0x116fc000u
#define PNDA_ABI 1u
_Static_assert(PNDA_NATIVE_FRAME+PNDA_FRAME_BYTES==PNDA_NATIVE_FRAME_END,"temporary frame extent");
enum pnda_phase { PNDA_COLD=0, PNDA_TEMPORARY=1, PNDA_LCD_CALL=2,
                  PNDA_NATIVE=3, PNDA_RELEASED=4 };
struct pnda_native_state {
    uint32_t phase,frame,control,last_tick,updates,io_calls;
    uint32_t takeover_count,release_count,temporary_cleared,reason;
    uint32_t timing[4],vcomp_updates;
    uint32_t blank_copies,blank_redraws,content_handoffs,copy_refusals;
};
/* Called only after complete decode/hash verification with MMU/cache off.
 * This adopts the powered decoder display into an already reserved extent.
 * The native dispatcher subsequently relinquishes it before native LCD work. */
int pnna_take(uint32_t decoder_frame,uint32_t control,uint32_t abi);
void pnna_tick(void);
int pnna_error(uint32_t error);
int pnna_before_copy(void *,const void *,uint32_t);
#endif
