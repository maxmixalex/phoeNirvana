/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_GROW_H
#define PN_DISK_GROW_H
#include <stdint.h>
/* Every operation addresses sectors on the source or appends to a new file.
 * The source has no write callback. 32 sectors of caller-owned scratch. */
struct pn_copy_io {
    int (*read)(void*, uint32_t, uint32_t, uint8_t*);
    int (*append)(void*, const uint8_t*, uint32_t);
    void* owner;
};
/* Plan only. Scratch receives 12 replacement sectors, then the two
 * relocated banks to append at the old EOF. No source data is copied. */
int pn_grow_plan(const struct pn_copy_io*, uint8_t*, const uint8_t[32], const uint8_t[32]);
int pn_grow(const struct pn_copy_io*, uint8_t*, const uint8_t[32], const uint8_t[32]);
#endif
