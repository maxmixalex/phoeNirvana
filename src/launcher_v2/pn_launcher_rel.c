/* SPDX-License-Identifier: MIT
 * Only the original OS owns this dispatch. Never use the guest ID, the
 * name of an instance or a saved Nest handoff to select executable code.
 */
#include "../nest/pn_nest_setup31.h"

const struct pnnest_rel_host* pnnest_launcher_rel(void) {
    static const struct pnnest_rel_host cm = PNNEST_CM_REL;
    static const struct pnnest_rel_host cx = PNNEST_SELECTED_REL;
    static const struct pnnest_rel_host cm_noncas = {0x102dc6b0u, 0x02000000u, 0x10394ea0u,
                                                     0x10ac6ed0u, 0,           0x103b2238u,
                                                     0x10369958u, 0x1036cd2cu, 0x103680f8u};
    static const struct pnnest_rel_host cx_cas = {
        0x103b1860u, 0x04000000u, 0x1046eee4u, 0x113ef744u, 0x114a42dcu, 0x1048d3bcu, 0, 0, 0};
    const uint32_t signature = *(const volatile uint32_t*)0x10000020u;
    if (signature == cm.signature)
        return &cm;
    if (signature == cx.signature)
        return &cx;
    if (signature == 0x102dbf20u)
        return &cm_noncas;
    if (signature == 0x103b1e60u)
        return &cx_cas;
    return 0;
}
