/* SPDX-License-Identifier: MIT */
#ifndef CX_CAPTURE_POWER_H
#define CX_CAPTURE_POWER_H
#include "pn_identity_read.h"
#define CX_POWER_ID_OFFSET 0x1537fc0u
/* A host power handoff belongs to this boot's stock release, independent
 * of which guest will run its suspend and shutdown consumers. */
#define CX_POWER_TAG 0x57505843u /* CXPW */
static inline int cx_capture_power(struct pn_platform_identity* out, uint8_t* work) {
    /* Take the exact service from the qualified stock ABI profile. */
    const uint32_t signature = *(const volatile uint32_t*)0x10000020u;
    uint32_t read_nand = 0;
#define PN_READ(sig, board, read, ...)                                                             \
    if ((sig) == signature && PN_BOARD_MODEL(board) == 1u)                                         \
        read_nand = (read);
    PN_STOCK_PROFILES(PN_READ)
#undef PN_READ
    return read_nand && pn_identity_read(out, work, signature, read_nand, CX_POWER_TAG, signature);
}
#endif
