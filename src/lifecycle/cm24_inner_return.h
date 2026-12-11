/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_INNER_RETURN_H
#define PHOE_CM24_INNER_RETURN_H
#include <stdint.h>
#include "cm24_log_pause.h"
#include "cm24_fs_sync.h"
#include "cm24_namespace.h"
enum { PNINNER_CONTEXT=-5801, PNINNER_IDENTITY=-5802, PNINNER_NATIVE=-5803,
       PNINNER_LOCK=-5804, PNINNER_RELEASE=-5805, PNINNER_FILES=-5806 };
struct pnret_cm24_inner_receipt {
    uint32_t magic,stage,task,unmounted,removed,last_object,release_fault;
    int32_t result,native_status;
    struct pnlog_cm24_receipt logger;
    struct pnns_cm24_lease lease;
    struct pnfs_cm24_receipt sync;
};
/* One attempt only. Any failure after quiesce begins is terminal. No routine
 * restores writable UI, resumes the logger, closes the outer resident stack,
 * or restarts. These functions retain native preemption8 through detach. */
int32_t pnret_cm24_inner_quiesce(struct pnret_cm24_inner_receipt *);
int32_t pnret_cm24_inner_sync(struct pnret_cm24_inner_receipt *);
int32_t pnret_cm24_inner_detach(struct pnret_cm24_inner_receipt *);
extern struct pnret_cm24_inner_receipt pnret_cm24_inner_receipt;
void pnret_cm24_inner_probe(void);
#endif
