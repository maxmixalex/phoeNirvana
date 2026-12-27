/* SPDX-License-Identifier: MIT
 * Only the original OS owns this dispatch. Never use the guest ID, the
 * name of an instance or a saved Nest handoff to select executable code.
 */
#include "../nest/pn_nest_setup31.h"

const struct pnnest_rel_host* pnnest_launcher_rel(void) {
    static const struct pnnest_rel_host cm = PNNEST_CM_REL;
    static const struct pnnest_rel_host cx = PNNEST_SELECTED_REL;
    const uint32_t signature = *(const volatile uint32_t*)0x10000020u;
    if (signature == cm.signature)
        return &cm;
    if (signature == cx.signature)
        return &cx;
    return 0;
}
