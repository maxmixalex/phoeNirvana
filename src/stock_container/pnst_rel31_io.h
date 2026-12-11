#ifndef PHOE_PNST_REL31_IO_H
#define PHOE_PNST_REL31_IO_H
/* SPDX-License-Identifier: MIT
 * Borrowed ordinary-file handle adapter; no physical storage operations.
 * The integration must pin and retain the live original file-service code.
 */
#include "pnsc_transaction.h"

#define PNST_REL31_IMAGE_SHA256 "c4adaaf100a51a015587ed788f32fad77c4452dca1cc94ca644db08de5a3477d"
#define PNST_REL31_HEADER_PREFIX 64u
enum pnst_rel31_durability {
    PNST_REL31_PROVEN_FLUSH_AND_LOWER = 1,
    PNST_REL31_CLOSE_REBUILD_AND_LOWER = 2
};
struct pnst_rel31_native {
    int32_t (*seek)(int32_t fd, int32_t offset, uint32_t whence);
    int32_t (*read)(int32_t fd, void *, uint32_t bytes);
    int32_t (*write)(int32_t fd, const void *, uint32_t bytes);
};
typedef int32_t (*pnst_rel31_lease_fn)(void *, uint32_t epoch);
/* A successful commit must provide the strong pnst_io sync guarantee. It may
 * close/unmount/sync/remount/reopen, updating *fd even on failure for cleanup.
 * A simple file flush is not implicitly admitted by this interface. */
typedef int32_t (*pnst_rel31_commit_fn)(void *, int32_t *fd);
struct pnst_rel31_owner {
    const struct pnst_rel31_native *native;
    pnst_rel31_lease_fn lease;
    pnst_rel31_commit_fn commit;
    void *lease_owner, *commit_owner;
    int32_t fd, last_native_result, last_error;
    uint32_t epoch, active, busy, file_bytes, size_known, header_bound, durability;
    uint32_t reads, writes, syncs;
    uint8_t header[PNST_REL31_HEADER_PREFIX];
};
/* Separate immutable per-lease binding. Never overwrite or reuse it while a
 * pnst_context still references it. Changing an owner epoch revokes old binds.
 * The owner actually holds the exclusive lease; the number alone is no lock. */
struct pnst_rel31_binding { struct pnst_rel31_owner *owner; uint32_t epoch; };

/* Owner and binding must initially be zeroed. Configure borrows fd and never
 * creates/closes/truncates a file. Revoke then dispose/reconstruct at the owner
 * layer. Every configuration after revoke must use a strictly larger epoch;
 * do not zero/reuse owner storage while stale bindings may still exist. */
int32_t pnst_rel31_configure(struct pnst_rel31_owner *,
    const struct pnst_rel31_native *, int32_t fd, uint32_t epoch,
    pnst_rel31_lease_fn, void *lease_owner,
    pnst_rel31_commit_fn, void *commit_owner, uint32_t durability);
int32_t pnst_rel31_bind(struct pnst_rel31_binding *, struct pnst_rel31_owner *, uint32_t epoch);
void pnst_rel31_revoke(struct pnst_rel31_owner *);
const struct pnst_io *pnst_rel31_io(void); /* resize is always NULL */

/* Validates/binds the immutable header BEFORE pnst_open can replay/sync.
 * Use this wrapper, rather than directly opening an unbound adapter. */
int32_t pnst_rel31_open_context(struct pnst_context *, struct pnst_rel31_binding *,
                              const uint8_t expected_uuid[16], uint32_t expected_sectors);
/* Address factory only. Calling it does not establish the image/hash/closure
 * or lower durability proof; those are mandatory integration prerequisites. */
const struct pnst_rel31_native *pnst_rel31_pinned_native(void);
uint32_t pnst_rel31_owner_bytes(void);
#endif
