/* SPDX-License-Identifier: MIT
 * First-generation colour CX with modern Ndless. Native service IDs stay
 * constant across OS releases, but not every SDK entry exists on every OS.
 */
#include "link.h"
extern unsigned hwtype(void), subtype(void);

int link_available(uint32_t os_word) {
    (void)os_word;
    if (!hwtype() || subtype() != 0)
        return 0;
    static const uint16_t required[] = {5, 6, 14, 269, 270, 272, 273, 276, 277, 278, 283, 284};
    for (unsigned i = 0; i < sizeof(required) / sizeof(required[0]); ++i)
        if (!available(required[i]))
            return 0;
    return 1;
}

uint32_t link_max(handle connection) {
    /* TI_NN_GetConnMaxPktSize (271) is absent on 4.5.0. The receiver
     * negotiates legacy NavNet and uses its one-byte payload length. */
    (void)connection;
    return 254;
}
