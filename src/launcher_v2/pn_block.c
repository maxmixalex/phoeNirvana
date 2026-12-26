/* SPDX-License-Identifier: MIT */
#include "pn_block.h"
#include <string.h>

static int length(const uint8_t** p, const uint8_t* end, unsigned n, unsigned room,
                  unsigned* result) {
    if (n == 15) {
        unsigned v;
        do {
            if (*p == end || n > room)
                return 0;
            v = *(*p)++;
            n += v;
        } while (v == 255);
    }
    *result = n;
    return n <= room;
}

int pn_block_decode(uint8_t* dst, unsigned out, const uint8_t* p, unsigned in) {
    if (!dst || !p || out > 65536 || in > 65809 || !in || !out)
        return 0;
    const uint8_t* end = p + in;
    unsigned done = 0;
    while (p < end) {
        unsigned token = *p++, n;
        if (!length(&p, end, token >> 4, out - done, &n) || n > (unsigned)(end - p))
            return 0;
        memcpy(dst + done, p, n);
        done += n;
        p += n;
        if (p == end)
            return done == out;
        if (end - p < 2 || out - done < 4)
            return 0;
        unsigned distance = p[0] + 256u * p[1];
        p += 2;
        if (!distance || distance > done || !length(&p, end, token & 15, out - done - 4, &n))
            return 0;
        n += 4;
        /* Repeated bytes and runs are common in unused guest RAM. */
        if (distance == 1)
            memset(dst + done, dst[done - 1], n);
        else if (distance >= n)
            memcpy(dst + done, dst + done - distance, n);
        else
            for (unsigned i = 0; i < n; i++)
                dst[done + i] = dst[done + i - distance];
        done += n;
    }
    return 0;
}
