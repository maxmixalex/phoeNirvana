/* SPDX-License-Identifier: MIT */
#ifndef CX_CAPTURE_POWER_H
#define CX_CAPTURE_POWER_H
#include "pn_identity_read.h"
#define CX_POWER_ID_OFFSET 0x1537fc0u
#define CX_POWER_GUEST 0x10429ec0u
#define CX_POWER_ORIGINAL 0x103b1860u
static inline int cx_capture_power(struct pn_platform_identity* out, uint8_t* work) {
    /* Take the exact service from the qualified stock ABI profile. */
    uint32_t read_nand = 0;
#define PN_READ(sig, board, read, ...) \
    if ((sig) == CX_POWER_ORIGINAL && (board) == PN_BOARD_CX) \
        read_nand = (read);
    PN_STOCK_PROFILES(PN_READ)
#undef PN_READ
    return read_nand && pn_identity_read(out, work, CX_POWER_ORIGINAL, read_nand, CX_POWER_GUEST,
                                         CX_POWER_ORIGINAL);
}
#endif
