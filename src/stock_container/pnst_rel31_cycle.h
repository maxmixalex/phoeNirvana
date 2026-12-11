#ifndef PHOE_PNST_REL31_CYCLE_H
#define PHOE_PNST_REL31_CYCLE_H
/* SPDX-License-Identifier: MIT */
#include "pnst_rel31_io.h"

#define PNST_REL31_PATH_BYTES 160u
enum pnst_rel31_phase {
    PNST_REL31_IDLE=0, PNST_REL31_CLOSING=1, PNST_REL31_UNMOUNTING=2,
    PNST_REL31_LOWER_SYNC=3, PNST_REL31_MOUNTING=4, PNST_REL31_REOPENING=5
};
struct pnst_rel31_lifecycle {
    int32_t (*close)(int32_t fd);
    int32_t (*unmount)(void);
    int32_t (*mount)(void);
    int32_t (*open_existing)(const char *path);
};
struct pnst_rel31_cycle {
    const struct pnst_rel31_lifecycle *native;
    int32_t (*lower_sync)(void *);
    void *lower_owner;
    pnst_rel31_lease_fn lease;
    void *lease_owner;
    uint32_t epoch, active, phase, commits;
    int32_t last_error, last_native_result;
    char path[PNST_REL31_PATH_BYTES];
};

/* The caller holds one exclusive lease for the entire sequence. lower_sync
 * must persist all effects of close/unmount before mount/reopen. A controller
 * command submission or a cache-only flush is insufficient. Qualification of
 * the original file service and lower layer remains the integrator's duty.
 * Zero the owner initially; subsequent configurations need increasing epochs.
 * Path is copied, and open_existing must never create or truncate a file. */
int32_t pnst_rel31_cycle_configure(struct pnst_rel31_cycle *,
    const struct pnst_rel31_lifecycle *, const char *path, uint32_t epoch,
    pnst_rel31_lease_fn, void *lease_owner, int32_t (*lower_sync)(void *), void *lower_owner);
/* Supply this directly as pnst_rel31_configure's commit callback. The adapter
 * checks full immutable identity and size after success. A failed close makes
 * *fd=-1 before the uncertain native call; this handle must never be retried.
 * Later failures preserve a successfully reopened fd for caller cleanup. */
int32_t pnst_rel31_cycle_commit(void *, int32_t *fd);
void pnst_rel31_cycle_revoke(struct pnst_rel31_cycle *);
const struct pnst_rel31_lifecycle *pnst_rel31_pinned_lifecycle(void);
uint32_t pnst_rel31_cycle_bytes(void);
#endif
