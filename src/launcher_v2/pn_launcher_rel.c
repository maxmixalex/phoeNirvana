/* SPDX-License-Identifier: MIT
 * Only the original OS owns this dispatch. Never use the guest ID, the
 * name of an instance or a saved Nest handoff to select executable code.
 */
#include "pn_cx_host.h"

const struct pnnest_rel_host* pnnest_launcher_rel(void) {
    static const struct pnnest_rel_host cm = PNNEST_CM_REL;
    static const struct pnnest_rel_host cm_noncas = {0x102dc6b0u, 0x02000000u, 0x10394ea0u,
                                                     0x10ac6ed0u, 0,           0x103b2238u,
                                                     0x10369958u, 0x1036cd2cu, 0x103680f8u};
    const uint32_t signature = *(const volatile uint32_t*)0x10000020u;
    if (signature == cm.signature)
        return &cm;
    if (signature == 0x102dbf20u)
        return &cm_noncas;
    const struct pn_cx_host_info* cx = pn_cx_lookup(signature);
    return cx ? &cx->paths : 0;
}
