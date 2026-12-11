/* SPDX-License-Identifier: MIT
 * Bounded lossless font-bank component. No OS hooks are installed by this file.
 */
#ifndef PN_CM24_FONT_BANK_H
#define PN_CM24_FONT_BANK_H
#include <stdint.h>

#define PNFB_MAX_BANK_BYTES 131072u
enum { PNFB_OK = 0, PNFB_INVALID = -1, PNFB_CORRUPT = -2, PNFB_BUSY = -3 };

/* Packets: 0..127 => 1..128 literal bytes; 128..255 => 3..130 copies
 * of the following byte. Exact encoded and decoded lengths are required. */
int pnfb_decode(const uint8_t *src, uint32_t src_bytes, uint8_t *dst,
                uint32_t dst_bytes);
/* Independent standard LZ4 blocks, with exact output size and no dictionary. */
int pnfb_decode_lz4(const uint8_t *src, uint32_t src_bytes, uint8_t *dst,
                    uint32_t dst_bytes);

struct pnfb_cache {
    uint8_t *data;
    uint32_t capacity;
    uint32_t font_id, bank_id, bytes, crc32;
    uint32_t valid, borrows;
};

/* Caller serializes every acquire/release. A borrowed bank cannot be evicted.
 * The original renderer's pointer lifetimes and locking must be established
 * before this component can be connected to SetFont or row-pointer tables. */
int pnfb_acquire(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id,
                 const uint8_t *src, uint32_t src_bytes, uint32_t decoded_bytes,
                 uint32_t expected_crc32, const uint8_t **data);
int pnfb_acquire_lz4(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id,
                     const uint8_t *src, uint32_t src_bytes, uint32_t decoded_bytes,
                     uint32_t expected_crc32, const uint8_t **data);
int pnfb_release(struct pnfb_cache *cache, uint32_t font_id, uint32_t bank_id);
#endif
