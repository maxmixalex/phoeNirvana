/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_STAGE_H
#define PN_CX_STAGE_H
#include <stdint.h>

struct cx_stage {
    void* allocation;
    uint8_t* data;
    uint32_t size;
};
enum cx_stage_status {
    CX_STAGE_PATH = -1,
    CX_STAGE_OPEN = -2,
    CX_STAGE_LENGTH = -3,
    CX_STAGE_ALLOC = -4,
    CX_STAGE_MAPPING = -5,
    CX_STAGE_READ = -6,
    CX_STAGE_CLOSE = -7,
    CX_STAGE_IN_USE = -8
};
/* Initialize the object to zero. The input is opaque. This loader never
 * transfers execution or detaches the stock volume. Nonzero expected_bytes
 * requires an exact size match. The caller owns the allocation on success. */
int cx_stage_reserve(struct cx_stage*, uint32_t);
int cx_stage_load(struct cx_stage* stage, const char* launcher, const char* filename,
                  uint32_t expected_bytes);
void cx_stage_release(struct cx_stage* stage);
/* Read-only capacity probe. Load a small file into a larger contiguous
 * allocation. Only stage->size bytes contain file data. */
int cx_stage_probe(struct cx_stage* stage, const char* launcher, const char* filename,
                   uint32_t reserve_bytes);
#endif
