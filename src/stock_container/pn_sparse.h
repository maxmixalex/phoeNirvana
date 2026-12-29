/* SPDX-License-Identifier: MIT
 * The PNST journals and REL master stay at their original offsets. The
 * following two 4 KiB maps index append-only 64 KiB extents. No physical
 * sector is shared by two logical blocks. All callers are little endian.
 */
#ifndef PN_SPARSE_H
#define PN_SPARSE_H
#include <stdint.h>
enum {
    SP_SECTOR = 2048,
    SP_HEAD = 12 * SP_SECTOR,
    SP_BLOCK = 65536,
    SP_COUNT = 1280,
    SP_TABLE = 4096,
    SP_DATA = SP_HEAD + 2 * SP_TABLE,
    SP_MAGIC = 0x53564e50,
    SP_VERSION = 0x31303030,
    SP_KEEP = 512 * 1024
};
struct sp_map {
    uint32_t tag, used;
    uint16_t slot[SP_COUNT];
    uint8_t spare[SP_TABLE - 12 - SP_COUNT * 2];
    uint32_t crc;
};
_Static_assert(sizeof(struct sp_map) == SP_TABLE, "sparse map geometry");

static inline unsigned sp_word(const void* p) {
    const uint8_t* b = p;
    return b[0] | (unsigned)b[1] << 8 | (unsigned)b[2] << 16 | (unsigned)b[3] << 24;
}
static inline int sp_header(const void* p) {
    const uint8_t* b = p;
    return sp_word(b + 56) == SP_MAGIC && sp_word(b + 60) == SP_VERSION;
}
static inline void sp_mark(void* p, int enabled) {
    uint8_t* b = p;
    for (unsigned i = 0; i < 4; i++) {
        b[56 + i] = enabled ? (uint8_t)(SP_MAGIC >> (8 * i)) : 0;
        b[60 + i] = enabled ? (uint8_t)(SP_VERSION >> (8 * i)) : 0;
    }
}
static inline unsigned sp_sum(const struct sp_map* m) {
    /* Reflected IEEE CRC-32, four bits per step. Every newly allocated
     * extent updates both maps. A 64-byte table fits both resident slots. */
    static const uint32_t nibble[16] = {
        0x00000000u, 0x1db71064u, 0x3b6e20c8u, 0x26d930acu, 0x76dc4190u, 0x6b6b51f4u,
        0x4db26158u, 0x5005713cu, 0xedb88320u, 0xf00f9344u, 0xd6d6a3e8u, 0xcb61b38cu,
        0x9b64c2b0u, 0x86d3d2d4u, 0xa00ae278u, 0xbdbdf21cu,
    };
    const uint8_t* p = (const uint8_t*)m;
    uint32_t v = ~0u;
    for (unsigned j = 0; j < SP_TABLE - 4; j++) {
        v ^= p[j];
        v = (v >> 4) ^ nibble[v & 15u];
        v = (v >> 4) ^ nibble[v & 15u];
    }
    return ~v;
}
static inline unsigned sp_end(const struct sp_map* m) {
    return SP_DATA + m->used * SP_BLOCK;
}
static inline int sp_good(const struct sp_map* m, unsigned sectors) {
    if (m->tag != SP_MAGIC || !sectors || sectors > 40960 || sectors % 8192 ||
        m->used > sectors / 32 || m->crc != sp_sum(m))
        return 0;
    uint32_t seen[SP_COUNT / 32];
    for (unsigned i = 0; i < SP_COUNT / 32; i++)
        seen[i] = 0;
    unsigned n = 0;
    for (unsigned k = 0; k < SP_COUNT; k++) {
        unsigned v = m->slot[k];
        if (!v)
            continue;
        if (k >= sectors / 32 || v > m->used)
            return 0;
        --v;
        unsigned bit = 1u << (v & 31);
        if (seen[v >> 5] & bit)
            return 0;
        seen[v >> 5] |= bit;
        ++n;
    }
    return n == m->used;
}
/* A cut may leave one copy a single allocation ahead. An older nonzero
 * mapping must never be replaced or aliased. */
static inline struct sp_map* sp_choose(struct sp_map* a, struct sp_map* b, unsigned sectors) {
    int x = sp_good(a, sectors), y = sp_good(b, sectors);
    if (!x)
        return y ? b : 0;
    if (!y)
        return a;
    if (a->used < b->used) {
        struct sp_map* t = a;
        a = b;
        b = t;
    }
    if (a->used - b->used > 1)
        return 0;
    for (unsigned k = 0; k < SP_COUNT; k++)
        if (a->slot[k] != b->slot[k] && (b->slot[k] || a->slot[k] != a->used))
            return 0;
    return a;
}
static inline unsigned sp_span(unsigned at, unsigned n) {
    unsigned left = at < SP_HEAD ? SP_HEAD - at : SP_BLOCK - ((at - SP_HEAD) & (SP_BLOCK - 1));
    return left < n ? left : n;
}
static inline unsigned sp_index(unsigned at) {
    return (at - SP_HEAD) / SP_BLOCK;
}
static inline unsigned sp_position(const struct sp_map* m, unsigned at) {
    if (at < SP_HEAD)
        return at;
    unsigned s = m->slot[sp_index(at)];
    if (!s)
        return ~0u;
    return SP_DATA + (s - 1) * SP_BLOCK + ((at - SP_HEAD) & (SP_BLOCK - 1));
}
#endif
