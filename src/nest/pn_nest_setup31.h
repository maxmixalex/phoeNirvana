/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_SETUP31_H
#define PHOE_NEST_SETUP31_H
#include "pn_nest_handoff.h"
/* REL uses one call layout. The older host resolves the active mount
 * from both paths. The later host supplies a single fixed mount. */
struct pnnest_rel_host {
    /* signature is the ABI of the embedded disk service. The original
     * OS word is independently preserved in pn_platform_identity. */
    uint32_t signature, ram_bytes, open, drive_head, mount, release;
    uint32_t drive_getter, resolver, converter;
};
#define PNNEST_CM_REL \
    {0x102dc6b0u, 0x02000000u, 0x10395630u, 0x10b22ed0u, 0, 0x103b29c8u, \
     0x1036a0e8u, 0x1036d4bcu, 0x10368888u}
#define PNNEST_SELECTED_REL                                                                        \
    {PNNS_REL_PROFILE, PN_STOCK31_RAM, PN_STOCK31_OPEN, PNNS_DRIVE_HEAD, PNR31_FX_MOUNT,            \
     PNR31_REL_RELEASE, 0, 0, 0}
#ifdef PN_UNIFIED
const struct pnnest_rel_host* pnnest_launcher_rel(void);
#else
/* Standalone stock-service tests and single-platform builds. */
static inline const struct pnnest_rel_host* pnnest_launcher_rel(void) {
#ifdef PNNS_REL_PROFILE
    static const struct pnnest_rel_host host = PNNEST_SELECTED_REL;
#else
    static const struct pnnest_rel_host host = PNNEST_CM_REL;
#endif
    return &host;
}
#endif
#define PNNS_HOST_ATTRIBUTES(h) ((h)->open + 0x1978u)
#define PNNS_HOST_MKDIR(h) ((h)->open + 0xee8u)
#define PNNS_HOST_SPACE(h) ((h)->open - 0x220u)

/* Launcher only, after trusted native root capture and before guest entry.
 * Ensure only the final nest directory under the existing launcher parent.
 * Return zero for an existing/created directory, -6101 for invalid authority,
 * -6104 for a file/type conflict, and -6102 for uncertain native I/O.
 * No source deletion, directory merge, cursor, or durability claim. */
int pnnest_setup31(const struct pnnest_handoff *);
#endif
