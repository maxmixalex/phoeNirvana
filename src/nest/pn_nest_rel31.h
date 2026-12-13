/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_REL31_H
#define PHOE_NEST_REL31_H
#include "pn_nest.h"

#define PNNEST_REL31_ENUM_LIMIT 512u
#define PNNEST_REL31_END ((int32_t)0xfffff430u)
enum pnnest_rel31_operation { PNNEST_REL31_LIST=1, PNNEST_REL31_READ=2,
                            PNNEST_REL31_JOURNALS=3 };
struct pnnest_rel31_api {
    /* first/next must supply the actual lower status for this request scope.
     * Native -3024 alone is not EOF: the original wrappers collapse errors. */
    int32_t (*first)(void *,const char *,uint32_t,int32_t *);
    int32_t (*next)(void *,uint32_t,int32_t *);
    int32_t (*end)(void *);
    int32_t (*open)(uint32_t,const char *,uint32_t,uint32_t);
    int32_t (*seek)(int32_t,int32_t,uint32_t);
    int32_t (*read)(int32_t,void *,uint32_t);
    int32_t (*close)(int32_t);
    int32_t (*attributes)(uint8_t *,const char *);
};
struct pnnest_rel31_request {
    uint32_t operation,sequence,cursor,offset,bytes,expected_size;
    char path[PNNEST_PATH_BYTES];
    uint32_t returned,next_cursor,size,kind;
    int32_t status;
    uint8_t data[PNNEST_BUFFER_BYTES];
};
struct pnnest_rel31 {
    const struct pnnest_rel31_api *api;
    int (*lease)(void *,uint32_t);
    void *owner;
    uint32_t epoch,busy,faulted,last_sequence,opened,closed;
    char queue_root[PNNEST_PATH_BYTES],native_path[PNNEST_PATH_BYTES];
    uint8_t directory[320];
    uint8_t bounce[PNNEST_BUFFER_BYTES];
};
/* Trusted capsule initialization only: resolved_queue_root is the actual
 * normal launcher's parent/nest, captured before stock handoff and verified
 * against its mounted volume. It must be canonical native drive syntax and
 * end in "\\nest\\". This function does not discover that root or accept it
 * from the guest. No caller-owned path/root pointer is retained.
 * lease is the SAME live epoch/serialization check used by the resident file
 * service; it must reject cold/closed/faulted mounts and non-owner reentry.
 */
int pnnest_rel31_bind(struct pnnest_rel31 *,const struct pnnest_rel31_api *,
    const char *resolved_queue_root,uint32_t epoch,int (*lease)(void *,uint32_t),void *);
/* All operations are read-only; no arbitrary file handles, write, unlink,
 * physical address or arbitrary root operation exists. Caller must marshal
 * request through the existing verified fixed shared payload and validate its
 * exact extent before calling. The component copies path/control fields and
 * uses a private 1 KiB bounce; no native API receives a shared data pointer.
 * One native file/cursor is opened and closed per request; none survives a
 * container commit/unmount. Current-session epoch, NOT durable object proof.
 * Stable source requires host writer exclusion for the entire transfer.
 * JOURNALS accepts only an empty path and zero read fields. It enumerates
 * canonical journal basenames in the captured launcher's parent directory,
 * derived from queue_root without changing that bound root. It shares the
 * ordinary monotonically increasing request sequence and cursor bound.
 */
int pnnest_rel31_request(struct pnnest_rel31 *,struct pnnest_rel31_request *);
/* Resident v2 authority only. Empty caller path selects the one fixed
 * sibling runtime resource; READ only, no enumeration or mutation. Shares
 * the original reader's monotonically increasing sequence and bounce. */
int pnnest_rel31_resource_request(struct pnnest_rel31 *,struct pnnest_rel31_request *);
/* Resident-only fixed-root variant for outbound target verification. The
 * captured queue remains the journal enumeration root; no guest pointer or
 * arbitrary path may select trusted_read_root. The resident supplies its
 * independently captured Documents or legacy queue root. */
int pnnest_rel31_request_root(struct pnnest_rel31 *,struct pnnest_rel31_request *,const char *trusted_read_root);
/* Exact CM3.1 c4adaaf1 inventory ABI only. For foreign PN_STOCK31_SIGNATURE
 * selections this returns NULL; CX addresses must be separately established. */
const struct pnnest_rel31_api *pnnest_rel31_cm_api(void);
/* Offline derived resident callsite observers only. Build qualification pins
 * the original BL identity and records these exact two replacements. The
 * wrappers call the same original lower functions and return unchanged ABI
 * results; they do not alter raw firmware or grant a filesystem operation. */
int32_t pnnest_rel31_first_lower(uint32_t,const char *,uint32_t,uint32_t,void *);
int32_t pnnest_rel31_next_lower(void *);
struct pnnest_rel31_observation {
    uint32_t active,sequence,last_sequence,expected,busy,calls,kind,fault;
    int32_t status;
};
extern volatile struct pnnest_rel31_observation pnnest_rel31_observer;
extern const uint32_t pnnest_rel31_observer_bytes;
#endif
