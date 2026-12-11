/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NATIVE_RETURN_H
#define PHOE_NATIVE_RETURN_H
#include <stdint.h>

/* The UI adapter must use the original document close/save pipeline. A
 * callback may run a native modal dialog; re-entry is rejected by state.
 * This service never chooses Discard and never retries a failed shutdown.
 */
enum pnret_state {
    PNRET_IDLE = 0, PNRET_CONFIRMING, PNRET_DOCUMENTS,
    PNRET_QUIESCING, PNRET_DRAINING, PNRET_INNER_SYNC,
    PNRET_INNER_UNMOUNT, PNRET_OUTER_CLOSE, PNRET_VERIFYING,
    PNRET_RESTARTING, PNRET_BLOCKED
};
enum pnret_result {
    PNRET_OK = 0, PNRET_CANCELLED = 1,
    PNRET_INVALID = -5401, PNRET_BUSY = -5402,
    PNRET_CONFIRM_FAILED = -5403, PNRET_DOCUMENT_FAILED = -5404,
    PNRET_QUIESCE_FAILED = -5405, PNRET_DRAIN_FAILED = -5406,
    PNRET_INNER_SYNC_FAILED = -5407, PNRET_INNER_UNMOUNT_FAILED = -5408,
    PNRET_OUTER_CLOSE_FAILED = -5409, PNRET_VERIFY_FAILED = -5410,
    PNRET_RESTART_RETURNED = -5411, PNRET_EXHAUSTED = -5412
};
enum pnret_shutdown_proof {
    PNRET_CLIENTS_STOPPED = 1u << 0,
    PNRET_NO_INFLIGHT_IO = 1u << 1,
    PNRET_INNER_DETACHED = 1u << 2,
    PNRET_OUTER_CLOSED = 1u << 3,
    PNRET_CONTROLLER_IDLE = 1u << 4,
    PNRET_NO_STORAGE_FAULT = 1u << 5,
    PNRET_RESTART_PROFILE_VALID = 1u << 6
};
#define PNRET_REQUIRED_PROOF 0x7fu
#define PNRET_MAGIC 0x34545250u

struct pnret_receipt {
    uint32_t magic, version, attempt, state, failed_stage;
    int32_t result, native_result;
    uint32_t completed_stages, proof, restart_calls;
};

struct pnret_ops {
    /* confirm: 1=explicit confirmation, 0=cancel, negative=error.
     * documents: 0=normal close pipeline completed, 1=user cancelled,
     * negative=error. Native Save/Discard/Cancel dialogs retain ownership
     * of the user's choice and all save-failure handling.
     */
    int32_t (*confirm)(void *);
    int32_t (*documents)(void *);
    /* Quiesce stops new application/USB work while permitting this task's
     * filesystem shutdown I/O. An error may have partially stopped clients:
     * it is terminal; no unproven rollback to a writable UI is attempted.
     */
    int32_t (*quiesce)(void *);
    int32_t (*drain)(void *);
    int32_t (*inner_sync)(void *);
    int32_t (*inner_unmount)(void *);
    int32_t (*outer_close)(void *);
    /* Actual native state must be checked AFTER all shutdown calls. Return
     * the exact required mask; a cached pre-shutdown observation is invalid.
     */
    uint32_t (*verify)(void *);
    /* Verified native restart, expected never to return. It is not a host
     * model reset or a jump into an in-memory stock-OS snapshot.
     */
    void (*restart)(void *);
};

/* Zero-initialized receipt is initialized once. BLOCKED is terminal for the
 * current loaded runtime. Do not zero it to recover after partial shutdown.
 * The caller owns serialization before the first entry; on the CM native UI
 * this is the original single UI task, not arbitrary application callers.
 */
int32_t pnret_initialize(struct pnret_receipt *);
int32_t pnret_request(struct pnret_receipt *,const struct pnret_ops *,void *);
#endif
