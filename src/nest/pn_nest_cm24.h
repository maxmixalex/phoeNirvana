/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_CM24_H
#define PHOE_NEST_CM24_H
#include "pn_nest.h"
#include "../save_service/cm24_file_io.h"
#ifdef PN_NEST_SHARED_BUFFER
/* The exact CM24 Documents getter returns /documents/. Reject an unexpected
 * root before writing this smaller module-private buffer. */
#define PNNEST_CM24_QUEUE_BYTES 32u
#else
#define PNNEST_CM24_QUEUE_BYTES PNNEST_PATH_BYTES
#endif
struct pnnest_cm24_source {
    int (*read)(void *,const char *,uint32_t,void *,uint32_t,uint32_t *);
    int (*poll)(void *);
    /* Actual two-filesystem lease, held through the entire call; original
     * host source is immutable while guest copies. No synthetic proof bit. */
    int (*lease)(void *);
    void *owner;
    /* Exact native attributes/lower status: OK only for confirmed absence,
     * CONFLICT for any existing target, IO for uncertain lookup failure. */
    int (*target_absent)(void *,const char *);
    /* Optional matched native session journal. READY follows independent
     * temporary readback; PUBLISHED follows independent target readback and
     * checked guest volume sync. This callback does not itself remove source. */
    int (*phase)(void *,uint32_t,const uint8_t[32]);
};
struct pnnest_cm24_copy {
    uint32_t busy,faulted,attempt,stage,copied;
    int result;
    int32_t descriptor;
    union {
        struct {char documents[256],target[256],temporary[256];};
        uint32_t directory_cursor[0x134/4];
    };
    uint8_t digest[32];
#ifdef PN_NEST_SHARED_BUFFER
    uint8_t *buffer;
#else
    uint8_t buffer[PNNEST_BUFFER_BYTES];
#endif
};
/* Actual original CM24 Documents getter used by cm24_save_publish.c and
 * verified by tools/verify_si34_save_paths.py. Never infers root from cwd/A:.
 * Native image/normal-task qualification remains the caller's responsibility. */
const char *pnnest_cm24_documents(void);
/* This is a usable source-retaining ordinary-file adapter, NOT the durable
 * generation backend above. Native guest primitives are exclusive create
 * 0x32, complete stream writes/close, SHA256 readback, no-replace rename.
 * Checked native size/EOF/close/hash uses the same bounded stream buffer;
 * every readback chunk polls power/cancellation under the actual lease.
 * No source/temporary unlink function is reachable, even after restart.
 * Attempts never reuse a temp name in this context; old names conflict and
 * remain for manual review. Strict UTF-8 flat names and interior spaces have
 * original ARM component roundtrip/no-replace evidence. Nested tree import waits
 * for exclusive parent ownership. docs must come from actual getter; tests
 * may inject API/docs/sync to exercise the same implementation.
 *
 * Returns PENDING_DURABILITY after a verified published copy and native sync,
 * because protocol1/lower_barrier=false cannot prove electrical durability.
 * Never interprets sync success as authority to delete the source. Any error
 * retains source and staging/target evidence, closes only the owned fd, and
 * latches uncertain I/O. A caller must surface result+stage to the ordinary UI.
 */
int pnnest_cm24_copy_inbound(struct pnnest_cm24_copy *,const struct cm24_file_api *,
    const struct pnnest_cm24_source *,const char *resolved_documents,
    const char *relative_name,uint32_t bytes,int (*native_sync)(void *),void *sync_owner);
/* Fresh source stream and independent complete target readback, within this
 * lease. Returns the content digest; does not adopt a journal or delete. */
int pnnest_cm24_compare_inbound(struct pnnest_cm24_copy *,const struct cm24_file_api *,
    const struct pnnest_cm24_source *,const char *,const char *,uint32_t);
/* Complete readonly exact-size digest. With api==NULL it reads the guarded
 * host stream; otherwise it pins and rechecks the original guest descriptor.
 * No publication, journal adoption, deletion or native flush occurs. */
int pnnest_cm24_read_digest(struct pnnest_cm24_copy *,const struct cm24_file_api *,
    const struct pnnest_cm24_source *,const char *,uint32_t);
/* Resolve the current queue, Documents/phoeNirvana/nest. Legacy resolution is
 * read-only compatibility; new enqueue/setup always use the current queue. */
int pnnest_cm24_queue_path(const char *resolved_documents,char queue[PNNEST_CM24_QUEUE_BYTES]);
int pnnest_cm24_legacy_queue_path(const char *resolved_documents,char queue[PNNEST_CM24_QUEUE_BYTES]);
/* Ensure only the fixed outbound queue directory below the actual
 * Documents getter. Existing directories require reads only; existing files,
 * symlinks/other types and uncertain errors are never replaced or adopted.
 * Each missing component requires a fresh poll and exclusive native mkdir.
 * created counts only successful mkdir calls; sync is called only after a
 * change, and does not upgrade the backend's durability contract. */
int pnnest_cm24_prepare_queue(const struct pnnest_cm24_source *,const char *resolved_documents,
    char queue[PNNEST_CM24_QUEUE_BYTES],int (*read_kind)(void *,const char *,uint32_t *),
    int (*make_directory)(void *,const char *),
    int (*native_sync)(void *),void *,uint32_t *created);
/* Called only after namespace release and logger resume. Only the exact
 * original affirmative dialog result can skip a low-power transfer. */
int pnnest_cm24_return_outcome(int,int admission_refused,int (*confirm)(void *),void *,uint32_t *ready);
/* Capture argv[0] semantics used by compressed_loader.c sibling(). Output is
 * POSIX launcher-parent/nest/, not an assumed REL drive name. Capsule root
 * binding must use the original mounted-volume path conversion separately. */
int pnnest_launcher_queue(const char *argv0,char out[PNNEST_PATH_BYTES]);
#endif
