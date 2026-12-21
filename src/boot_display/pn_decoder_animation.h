/* SPDX-License-Identifier: MIT */
#ifndef PN_DECODER_ANIMATION_H
#define PN_DECODER_ANIMATION_H
#include <stdint.h>
/* SRAM only, after source bounds checks and release of the original DRAM. */
void pnda_move_input(uint32_t source,uint32_t bytes);
int pnda_begin(void);
void pnda_progress(uint32_t,uint32_t,uint32_t);
void pnda_hash_progress(uint32_t,uint32_t);
int pnda_handoff(void);
#endif
