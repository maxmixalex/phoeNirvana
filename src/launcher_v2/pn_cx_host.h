/* SPDX-License-Identifier: MIT
 * Original-OS resources consulted before the resident takes over. The
 * resident ABI in paths.signature stays independent of the stock build.
 */
#ifndef PN_CX_HOST_H
#define PN_CX_HOST_H
#include "../nest/pn_nest_setup31.h"

struct pn_cx_host_info {
    uint32_t os, boot_record, ntm, sample;
    struct pnnest_rel_host paths;
};
const struct pn_cx_host_info* pn_cx_lookup(uint32_t os);
#endif
