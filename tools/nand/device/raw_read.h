/* SPDX-License-Identifier: MIT */
#ifndef PN_RAW_READ_H
#define PN_RAW_READ_H

#include <stdint.h>

/* Physical NAND page with its 64 spare bytes intact. */
#define PAGE_BYTES 2112u
#define PAGE_COUNT 65536u

int cm_raw_check(void);
int cm_raw_read(uint32_t page, uint8_t out[PAGE_BYTES]);
int cx_raw_check(void);
int cx_raw_read(uint32_t page, uint8_t out[PAGE_BYTES]);

/* Capture exposes a post-transfer status warning without losing physical data.
 * 0 clean, +1 repeated bytes match, +2 differing bytes (last sample returned).
 * Negative means no usable sample. Scratch must be a separate aligned page. */
int cm_raw_capture(uint32_t page, uint8_t out[PAGE_BYTES], uint8_t scratch[PAGE_BYTES]);
int cx_raw_capture(uint32_t page, uint8_t out[PAGE_BYTES], uint8_t scratch[PAGE_BYTES]);

#endif
