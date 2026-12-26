/* SPDX-License-Identifier: MIT */
#include "pn_cx_nest.h"
#include "../nest/pn_nest_retained.h"
#include "cx_disk_link.h"
#include "pn_nest_setup_capacity31.h"

#ifndef PNNS_REL_PROFILE
#error The named CX launcher requires the same REL profile as the resident.
#endif

int pnnest_cx_setup(struct pnnest_handoff* r, const char* launcher, const char* docs) {
    return pnnest_handoff_native_paths(r, launcher, docs);
}

int pnnest_cx_queues(struct pnnest_handoff* r, const char* name) {
    int rc = name ? pnnest_instance31(r, name) : -6101;
    return rc ? rc : pnnest_setup_capacity31(r);
}

int pnnest_cx_capture(uint8_t* guest, const struct pnnest_handoff* r) {
    if (!guest || PN_CX_NEST_OFFSET + 528u > pn_cx_layout.bytes)
        return -6101;
    struct pnnest_retained* saved = (void*)(guest + (PNNEST_RETAINED_ADDRESS - 0x10000000u));
    int rc = pnnest_retained_install(saved, sizeof(*saved), r, PNNEST_BOOT_CONTEXT_BYTES,
                                     PNNS_REL_PROFILE, PNNEST_RETAINED_EPOCH);
    if (rc)
        return rc;
    return pnnest_handoff_install_authority(r, PNNEST_BOOT_CONTEXT_BYTES, PNNS_REL_PROFILE,
                                            guest + 0x1540000u + PN_CX_NEST_OFFSET, 528u,
                                            PNNEST_RETAINED_EPOCH);
}
