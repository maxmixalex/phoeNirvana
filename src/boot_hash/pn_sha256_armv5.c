/* SPDX-License-Identifier: MIT
 * Launcher/maintenance adapter for the public-domain 7-Zip SHA-256 streaming ABI.
 * Buffering/padding follows Igor Pavlov's public-domain Sha256.c; compression
 * uses OpenSSL's Apache-2.0 ARMv4 integer routine. No CPU probing, NEON, ARMv8
 * instruction or external OpenSSL runtime is used on the ARM926EJ-S.
 */
#include "Sha256.h"
#include <string.h>

extern void sha256_block_data_order(UInt32 state[8], const Byte* data, size_t blocks);

#if defined(PN_SHA256_ZERO)
#include <stdint.h>
extern void pn_sha256_zero_block(UInt32 state[8]);
typedef uint32_t alias_word __attribute__((__may_alias__));
static int all_zero(const Byte* data) {
    /* Only the decoder's word-aligned, full 64-byte blocks enter here.
     * Check all sixteen words, including the tail, before specializing. */
    const alias_word* p = (const alias_word*)data;
    if (p[0])
        return 0;
    /* The high-frequency case is padding in the runtime image. Keep
     * a straight-line reduction so the ARM compiler can use LDM. */
    return !(p[1] | p[2] | p[3] | p[4] | p[5] | p[6] | p[7] | p[8] | p[9] | p[10] | p[11] | p[12] |
             p[13] | p[14] | p[15]);
}
#endif

static void Z7_FASTCALL software_blocks(UInt32 state[8], const Byte* data, size_t n) {
    /* The upstream assembler requires at least one block. Update can reach
     * this boundary with zero remaining blocks after finishing its buffer. */
#if defined(PN_SHA256_ZERO)
    if (n >= 2 && !((uintptr_t)data & 3u)) {
        const Byte* start = data;
        size_t run = 0;
        for (size_t i = 0; i < n; i++, data += 64) {
            if (!all_zero(data)) {
                run++;
                continue;
            }
            if (run)
                sha256_block_data_order(state, start, run);
            pn_sha256_zero_block(state);
            start = data + 64;
            run = 0;
        }
        if (run)
            sha256_block_data_order(state, start, run);
        return;
    }
#endif
    if (n)
        sha256_block_data_order(state, data, n);
}

BoolInt Sha256_SetFunction(CSha256* p, unsigned algo) {
    if (algo != SHA256_ALGO_DEFAULT && algo != SHA256_ALGO_SW)
        return False;
    p->v.vars.func_UpdateBlocks = software_blocks;
    return True;
}

void Sha256_InitState(CSha256* p) {
    static const UInt32 initial[8] = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
                                      0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
    p->v.vars.count = 0;
    memcpy(p->state, initial, sizeof(initial));
}

void Sha256_Init(CSha256* p) {
    p->v.vars.func_UpdateBlocks = software_blocks;
    Sha256_InitState(p);
}

void Sha256_Update(CSha256* p, const Byte* data, size_t size) {
    if (!size)
        return;
    unsigned pos = (unsigned)p->v.vars.count & 63u;
    unsigned need = 64u - pos;
    p->v.vars.count += size;
    if (size < need) {
        memcpy(p->buffer + pos, data, size);
        return;
    }
    if (pos) {
        memcpy(p->buffer + pos, data, need);
        software_blocks(p->state, p->buffer, 1);
        data += need;
        size -= need;
    }
    size_t blocks = size >> 6;
    software_blocks(p->state, data, blocks);
    data += blocks << 6;
    size &= 63u;
    if (size)
        memcpy(p->buffer, data, size);
}

static void be32(Byte* p, UInt32 value) {
    p[0] = (Byte)(value >> 24);
    p[1] = (Byte)(value >> 16);
    p[2] = (Byte)(value >> 8);
    p[3] = (Byte)value;
}

void Sha256_Final(CSha256* p, Byte* digest) {
    unsigned pos = (unsigned)p->v.vars.count & 63u;
    p->buffer[pos++] = 0x80;
    if (pos > 56u) {
        memset(p->buffer + pos, 0, 64u - pos);
        software_blocks(p->state, p->buffer, 1);
        pos = 0;
    }
    memset(p->buffer + pos, 0, 56u - pos);
    UInt64 bits = p->v.vars.count << 3;
    be32(p->buffer + 56, (UInt32)(bits >> 32));
    be32(p->buffer + 60, (UInt32)bits);
    software_blocks(p->state, p->buffer, 1);
    for (unsigned i = 0; i < 8; ++i)
        be32(digest + 4u * i, p->state[i]);
    Sha256_InitState(p);
}

void Sha256Prepare(void) { /* Software-only by construction. */ }
