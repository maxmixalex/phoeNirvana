/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX64_INNER_RETURN_H
#define PHOE_CX64_INNER_RETURN_H
#include <stdint.h>
#include "cx64_log_pause.h"
#include "cx64_fs_sync.h"
#include "cx64_namespace.h"
enum { PNINNER_CONTEXT=-5801, PNINNER_IDENTITY=-5802, PNINNER_NATIVE=-5803,
       PNINNER_LOCK=-5804, PNINNER_RELEASE=-5805, PNINNER_FILES=-5806 };
struct pnret_cx64_inner_receipt {
    uint32_t magic,stage,task,unmounted,removed,last_object,release_fault;
    int32_t result,native_status;
    struct pnlog_cx64_receipt logger;
    struct pnns_cx64_lease lease;
    struct pnfs_cx64_receipt sync;
};
/* One attempt only. Any failure after quiesce begins is terminal. No routine
 * restores writable UI, resumes the logger, closes the outer resident stack,
 * or restarts. These functions retain native preemption8 through detach. */
int32_t pnret_cx64_inner_quiesce(struct pnret_cx64_inner_receipt *);
int32_t pnret_cx64_inner_sync(struct pnret_cx64_inner_receipt *);
int32_t pnret_cx64_inner_detach(struct pnret_cx64_inner_receipt *);
extern struct pnret_cx64_inner_receipt pnret_cx64_inner_receipt;
void pnret_cx64_inner_probe(void);
#endif
