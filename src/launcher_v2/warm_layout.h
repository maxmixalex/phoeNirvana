/* SPDX-License-Identifier: MIT
 * The launcher's switch entry and the current board's SRAM decoder travel
 * together. The guest heap starts above this private area. */
#ifndef PN_WARM_LAYOUT_H
#define PN_WARM_LAYOUT_H
#define PW_CODE 0xa000
#define PW_DECODER 0xa000
#define PW_DATA 0x14000
#define PW_BYTES 0x18000
#define PW_END 0x24000
#define PW_INPUT 0x10100000
#define PW_LIMIT 0x10b00000
#define PW_CONTEXT 7320
#define PW_SEED 0x36574e50
#ifndef __ASSEMBLER__
#include <stdint.h>
static inline uint32_t pw_address(unsigned bytes) {
    return bytes == 0x171c000   ? 0x1171c000
           : bytes == 0x1700000 ? 0x11700000
           : bytes == 0x1800000 ? 0x11810000
                                : 0;
}
#endif
#endif
