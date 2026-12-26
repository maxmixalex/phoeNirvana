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

#endif
