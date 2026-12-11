/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_LOG_PAUSE_H
#define PHOE_CM24_LOG_PAUSE_H
#include <stdint.h>
enum { PNLOG_CONTEXT=-5601, PNLOG_BUSY=-5602, PNLOG_REQUEST=-5603,
       PNLOG_CLOSE=-5604, PNLOG_STATE=-5605, PNLOG_RESUME=-5606 };
struct pnlog_cm24_receipt {
    uint32_t state,task,close_before,close_after,paused_events,paused_task_state;
    int32_t pause_status,resume_status,result;
};
struct pnlog_cm24_close_record {
    uint32_t calls,sticky_error;
    int32_t flush_status,close_status;
};
extern volatile struct pnlog_cm24_close_record pnlog_cm24_closes;
/* Pauses the original dbg_log worker using its own command/ACK protocol.
 * Success is a temporary worker pause, not namespace exclusivity or a mount
 * close. The namespace coordinator must recheck the pause under its lease.
 * Other callers must not resume this worker until the owning lease releases.
 * Failure after a request is terminal to the caller; never proceed to detach.
 */
int32_t pnlog_cm24_pause(struct pnlog_cm24_receipt *receipt);
int32_t pnlog_cm24_resume(struct pnlog_cm24_receipt *receipt);
/* Exact replacement of the native void close routine. It retains both native
 * calls and the native closed state, while recording errors for the barrier. */
void pnlog_cm24_close_stream(void);
#endif
