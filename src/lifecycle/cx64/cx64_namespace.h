/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX64_NAMESPACE_H
#define PHOE_CX64_NAMESPACE_H
#include <stdint.h>

enum pnns_result {
    PNNS_OK=0, PNNS_CONTEXT=-5701, PNNS_BUSY=-5702, PNNS_IDENTITY=-5703,
    PNNS_ACTIVE_FILES=-5704, PNNS_NATIVE=-5705, PNNS_RELEASE=-5706
};
struct pnns_cx64_lease {
    uint32_t active,task,old_preemption,old_if,mount,drive,volume,table;
    uint32_t list_mutex,serial_mutex,drive_mutex,table_mutex,handle;
    uint32_t drive_acquired,owner_entered,list_acquired,preemption_changed;
    uint32_t open_files,release_fault,stage;
    int32_t native_status,result;
    uint32_t readonly_entry,readonly_owner,observed_readonly_entries;
    uint32_t log_entry,log_owner,log_backing_file,paused_events,paused_task_state;
    uint32_t teardown_transferred;
};

/* Exact CX64 task-context candidate. A zeroed lease is required. Acquire uses
 * the original preemption, REL mutex and REL owner-depth primitives; no mutex
 * count, owner field, task pointer or task flag is synthesized by this code.
 * Admission never waits on a busy resource: counters/queues are checked while
 * IRQ/FIQ are briefly masked, before original blocking APIs can be reached.
 * It retains the real drive and REL serial mutexes, and restores IRQ/FIQ before
 * returning. Same-task REL calls use the original owner-depth recursive path.
 * VFS locks and the list mutex are NOT retained across ordinary file calls.
 *
 * This component's successful return proves these concrete lock operations,
 * not yet closure of every IRQ/HISR/indirect storage call. Whole-OS integration
 * must qualify those routes before using it around a publication callback.
 * No caller-provided permission/qualification bit can skip any admission.
 * No UI or filesystem callbacks are invoked by this component itself.
 *
 * Retained A handles are restricted to the uniquely identified, mode-0
 * (read-only) guest resource archive owned by the same native task and the fixed
 * mode-2 \\phoe-log.bin block backend owned by the original dbg_log TASK.
 * The latter requires the original logger to be closed, its resume event
 * clear, and its TASK blocked in the original event wait. The coordinator
 * must first obtain a successful pnlog_cx64_pause receipt (including checked
 * fflush/fclose), then acquire this lease; this component rechecks actual
 * paused state while I/F and preemption are disabled. It does not interpret
 * a caller's Boolean as pause proof or close any retained backend itself.
 * End requires the same task and the same retained sources/backends (if any),
 * with every publication-created handle closed. Release failure
 * is uncertain ownership: preemption remains disabled, release_fault is set,
 * and the integration must take its explicit stop/recovery path. It must not
 * retry publication or simply erase/reinitialize the lease.
 */
int32_t pnns_cx64_acquire(struct pnns_cx64_lease *);
int32_t pnns_cx64_release(struct pnns_cx64_lease *);
/* Irreversible ownership transfer for the normal native unmount coordinator,
 * after a successful acquire of the SAME lease. Rechecks the admitted handles,
 * logger pause and all lock identities, leaves owner-depth, releases drive and
 * serial, and restores the saved I/F mask. Preemption stays disabled (8), so
 * native I/O interrupts can make progress. The receipt becomes terminal:
 * teardown_transferred=1, active=0, stage=6, preemption_changed=1. No acquire,
 * release or second transfer may reuse it. The coordinator now owns the saved
 * preemption state and must follow its separately qualified unmount/failure
 * path. This function does not unmount, close handles or promise exclusion of
 * clients that might run after a later explicit scheduler wait.
 */
int32_t pnns_cx64_drop_for_teardown(struct pnns_cx64_lease *);
#endif
