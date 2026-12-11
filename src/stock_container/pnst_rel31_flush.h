#ifndef PHOE_PNST_REL31_FLUSH_H
#define PHOE_PNST_REL31_FLUSH_H
/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_io.h"
enum pnst_rel31_flush_phase {
    PNST_REL31_FLUSH_IDLE=0, PNST_REL31_FILE_FLUSH=1, PNST_REL31_FLUSH_LOWER=2
};
struct pnst_rel31_flush {
    int32_t (*qualified_flush)(int32_t fd);
    int32_t (*lower_sync)(void *);
    void *lower_owner;
    pnst_rel31_lease_fn lease;
    void *lease_owner;
    uint32_t epoch, active, phase, commits;
    int32_t last_error, last_native_result;
};
/* Only an independently qualified public-file-flush implementation may be
 * supplied here. It must validate the original mount's effective commit
 * policy and use the original public API. lower_sync must order and complete
 * its writes. The caller's lease excludes all filesystem/controller actors.
 * This strategy preserves the exact descriptor and mounted filesystem.
 * Zero initially; configuring a revoked owner requires a larger epoch. */
int32_t pnst_rel31_flush_configure(struct pnst_rel31_flush *,
    int32_t (*qualified_flush)(int32_t),uint32_t epoch,
    pnst_rel31_lease_fn,void *lease_owner,int32_t (*lower_sync)(void *),void *lower_owner);
int32_t pnst_rel31_flush_commit(void *,int32_t *fd);
void pnst_rel31_flush_revoke(struct pnst_rel31_flush *);
uint32_t pnst_rel31_flush_bytes(void);
#endif
