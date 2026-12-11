/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_CM24_H
#define PHOE_NEST_CM24_H
#include "pn_nest.h"
#include "../save_service/cm24_file_io.h"
struct pnnest_cm24_source {
    int (*read)(void *,const char *,uint32_t,void *,uint32_t,uint32_t *);
    int (*poll)(void *);
    /* Actual two-filesystem lease, held through the entire call; original
     * host source is immutable while guest copies. No synthetic proof bit. */
    int (*lease)(void *);
    void *owner;
};
struct pnnest_cm24_copy {
    uint32_t busy,faulted,attempt,stage,copied;
    int result;
    int32_t descriptor;
    char documents[256],target[256],temporary[256];
    uint8_t digest[32],buffer[PNNEST_BUFFER_BYTES];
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
/* Capture argv[0] semantics used by compressed_loader.c sibling(). Output is
 * POSIX launcher-parent/nest/, not an assumed REL drive name. Capsule root
 * binding must use the original mounted-volume path conversion separately. */
int pnnest_launcher_queue(const char *argv0,char out[PNNEST_PATH_BYTES]);
#endif
