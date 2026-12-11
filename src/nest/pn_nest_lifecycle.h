/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_LIFECYCLE_H
#define PHOE_NEST_LIFECYCLE_H
#include "pn_nest.h"
#include "../lifecycle/native_return.h"

#define PNNEST_QUEUE_BUDGET 128u
struct pnnest_queue_report {
    uint32_t visited,copied,moved,pending,conflicts;
    int result;
    char last_path[PNNEST_PATH_BYTES];
};
struct pnnest_queue {
    struct pnnest_context *context;
    const struct pnnest_io *io;
    void *owner;
    /* Read-only bounded iterator over QUEUE SOURCE and active private journal
     * entries, de-duplicated by relative path. Include source-absent recovery
     * items. Cursor is an opaque monotonic enumeration token, not a directory
     * index invalidated by removal. A call returns one path or ABSENT; all
     * handles close before returning. Names are rechecked under transfer's
     * real two-volume lease. Must never recurse outside the resolved queue.
     */
    int (*next)(void *,uint32_t,uint64_t *,char *,uint32_t);
};
/* Call synchronously after the actual guest filesystem mount AND ordinary
 * recovery have succeeded, while both file services are live. The adapter
 * does not manufacture those lifecycle events or infer drive roots. */
int pnnest_after_mount(struct pnnest_queue *,struct pnnest_queue_report *);
int pnnest_queue_run(struct pnnest_queue *,uint32_t,struct pnnest_queue_report *);

/* Uses the existing native Return coordinator. The original documents()
 * callback completes all unsaved-document dialogs first; Nest runs next,
 * before quiesce, drain, unmount or outer-close. Cancellation performs no Nest
 * calls. A pending/conflicting copy is reported in nest_report and Return may
 * continue because source is preserved. I/O/ownership/low-battery failure
 * blocks shutdown. No new menu, thread, framebuffer or permission prompt.
 * This wrapper must replace a real caller of pnret_request to be active; it
 * is NOT installed into firmware by linking this component alone.
 */
struct pnnest_return {
    const struct pnret_ops *original;
    void *original_owner;
    struct pnnest_queue *queue;
    struct pnnest_queue_report nest_report;
};
int32_t pnnest_return_request(struct pnret_receipt *,struct pnnest_return *);
#endif
