/* SPDX-License-Identifier: MIT */
#include "pn_block.h"
#include <assert.h>
#include <string.h>

int main(void) {
    uint8_t output[16];
    const uint8_t overlap[] = {0x23, 'a', 'b', 2, 0, 0x30, 'x', 'y', 'z'};
    const uint8_t run[] = {0x17, 'c', 1, 0, 0x10, 'd'};
    const uint8_t zero[] = {0x10, 7, 0, 0};
    const uint8_t outside[] = {0x10, 7, 2, 0};
    const uint8_t truncated[] = {0xf0, 0xff};
    const uint8_t oversized[] = {0x1f, 7, 1, 0, 0xff, 2};
    memset(output, 0xa5, sizeof output);
    assert(pn_block_decode(output, 12, overlap, sizeof overlap));
    assert(!memcmp(output, "ababababaxyz", 12));
    assert(pn_block_decode(output, 13, run, sizeof run));
    assert(!memcmp(output, "ccccccccccccd", 13));
    assert(!pn_block_decode(output, 12, run, sizeof run));
    assert(!pn_block_decode(output, 14, run, sizeof run));
    assert(!pn_block_decode(output, 13, zero, sizeof zero));
    assert(!pn_block_decode(output, 13, outside, sizeof outside));
    assert(!pn_block_decode(output, 13, truncated, sizeof truncated));
    assert(!pn_block_decode(output, 13, oversized, sizeof oversized));
    assert(output[13] == 0xa5);
    return 0;
}
