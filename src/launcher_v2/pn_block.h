/* SPDX-License-Identifier: MIT */
#ifndef PN_BLOCK_H
#define PN_BLOCK_H
#include <stdint.h>
/* An independent LZ4 block, with exact input and output extents. */
int pn_block_decode(uint8_t*, unsigned, const uint8_t*, unsigned);
#endif
