/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_NAMESPACE_QUEUE_H
#define PHOE_CM24_NAMESPACE_QUEUE_H
#include "cm24_namespace.h"

/* Experimental owner recursion around REAL native VFS/list semaphores. The
 * state describes successful native obtains, never grants ownership itself.
 * A task other than owner takes the untouched native waiting path. This does
 * not qualify lower driver callbacks, IRQ clients, or staging-path ownership.
 */
struct pnq_cm24_state {
    uint32_t active,owner,lease,vfs_mask,list_mutex,list_depth;
    uint32_t vfs_depth[8];
    uint32_t owner_passes,foreign_waits,fault,entry,index,cpsr,current;
    uint32_t physical_obtains,physical_releases;
    uint32_t foreign_completed,last_foreign_task,last_foreign_entry;
    int32_t last_foreign_status;
};
extern volatile struct pnq_cm24_state pnq_cm24;
int32_t pnq_cm24_take_vfs(struct pnns_cm24_lease *);
int32_t pnq_cm24_activate(struct pnns_cm24_lease *);
int32_t pnq_cm24_validate(struct pnns_cm24_lease *);
int32_t pnq_cm24_deactivate(struct pnns_cm24_lease *);
int32_t pnq_cm24_drop_vfs(struct pnns_cm24_lease *);
int32_t pnq_cm24_list_obtain(void);
int32_t pnq_cm24_list_release(void);
int32_t pnq_cm24_vfs_obtain(uint32_t);
int32_t pnq_cm24_vfs_release(uint32_t);
void pnq_cm24_terminal(void) __attribute__((noreturn));
#endif
