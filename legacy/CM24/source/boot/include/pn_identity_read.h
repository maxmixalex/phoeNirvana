/* SPDX-License-Identifier: MIT */
#ifndef PN_IDENTITY_READ_H
#define PN_IDENTITY_READ_H
#include "pn_platform_identity.h"

/* Both callers run under the original OS, before the storage handoff.
 * Only the capture, never either 4096-byte input, is retained by the guest. */
static inline int pn_identity_read(struct pn_platform_identity* identity, uint8_t* scratch,
                                   uint32_t signature, uint32_t read_nand, uint32_t tag0,
                                   uint32_t tag1) {
    typedef void (*read_fn)(void*, int, int, int, int, void*);
    uint8_t* second = scratch + 4096;
    if (signature != *(const volatile uint32_t*)0x10000020u)
        return 0;
    for (unsigned n = 0; n < 4096; ++n) {
        scratch[n] = 0xa5;
        second[n] = 0x5a;
    }
    ((read_fn)read_nand)(scratch, 4096, 0, 0, 0, 0);
    ((read_fn)read_nand)(second, 4096, 0, 0, 0, 0);
    return pn_platform_identity_capture(identity, scratch, second,
                                        *(const volatile uint32_t*)0x900a0000u,
                                        *(const volatile uint32_t*)0x10000020u, tag0, tag1) &&
           identity->original_OS_signature == signature;
}
#endif
