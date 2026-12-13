#ifndef PHOE_RESIDENT_FORMAT3_H
#define PHOE_RESIDENT_FORMAT3_H
#include "stock_container.h"
#include "pnst_rel31_cycle.h"
#if defined(PNR_PHYSICAL31)
#include "pnst_rel31_flush.h"
#endif

/* One capsule owns one mounted original REL filesystem and one ordinary file.
 * Caller supplies gateway serialization/interrupt exclusion, an exclusive
 * filesystem lease, a qualified lower sync and a stable 8192-byte payload.
 * Initialization opens an existing file only. No format/resize/raw media API.
 * CLOSED/FAULT are terminal: reclaim/reconstruct the owning capsule to reopen.
 */
enum pnr3_state { PNR3_EMPTY=0, PNR3_OPENING=1, PNR3_READY=2,
                  PNR3_CLOSING=3, PNR3_CLOSED=4, PNR3_FAULT=5 };
struct pnr3_config {
    uint8_t uuid[16];
    uint32_t sectors, epoch;
    uintptr_t payload;
    const char *path;
};
struct pnr3_service {
    struct pnst_context transaction;
    struct pnst_rel31_owner file;
    struct pnst_rel31_cycle cycle;
#if defined(PNR_PHYSICAL31)
    struct pnst_rel31_flush flush;
#endif
    struct pnst_rel31_binding binding;
    pnst_rel31_lease_fn external_lease;
    void *external_owner;
    uintptr_t payload;
    uint8_t uuid[16];
    uint32_t sectors, epoch, state, busy, lease_failed;
    int32_t last_core_error;
};
extern const uint32_t pnr3_layout[6]; /* inspection offsets, not a request ABI */
int32_t pnr3_init(struct pnr3_service *,const struct pnr3_config *,
                 pnst_rel31_lease_fn,void *lease_owner,
                 int32_t (*lower_sync)(void *),void *lower_owner);
int32_t pnr3_read(struct pnr3_service *,uint32_t lba,void *,uint32_t count);
/* Changed bytes use recovered transaction.last_txid + 1; request sequence is
 * not an input. Byte-identical data consumes no transaction ID and still
 * crosses the original sync barrier. Reads, identity/lease checks and failures
 * are unchanged; differing data retains all journal and replay barriers. */
int32_t pnr3_write(struct pnr3_service *,uint32_t lba,const void *,uint32_t count);
int32_t pnr3_sync(struct pnr3_service *);
/* Sync/recoverable close, then final close/unmount/lower-sync without reopen. */
int32_t pnr3_close(struct pnr3_service *);
void pnr3_revoke(struct pnr3_service *);
int32_t pnr3_result(int32_t core_result);
uint32_t pnr3_service_bytes(void);
#ifdef PN_RESIDENT_FORMAT3_TEST
/* Host unit tests inject ABI-compatible callbacks. The resident production
 * entry always uses the hash-pinned original function factories. */
int32_t pnr3_test_init(struct pnr3_service *,const struct pnr3_config *,
    pnst_rel31_lease_fn,void *,int32_t (*)(void *),void *,
    const struct pnst_rel31_native *,const struct pnst_rel31_lifecycle *);
#endif
#endif
