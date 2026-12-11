/* SPDX-License-Identifier: MIT
 * Offline ordinary-GUI diagnostic only. Never a production allocator policy.
 */
#ifndef PHOE_CM24_OOM_PROBE_H
#define PHOE_CM24_OOM_PROBE_H
#include <stdint.h>
#define PNMP_CAPACITY 4096u
#define PNMP_LEDGER_BYTES (PNMP_CAPACITY*32u)
struct pnmp_record {
    uint32_t pointer,requested,kind,owner,extent;
    uint32_t free_called,free_returned,free_verified;
};
struct pnmp_phase {uint32_t request,calls,allocated,native_NULL,errno_value;};
struct pnmp_state {
    uint32_t magic,stage,fault,task,cpsr,caller_lr,default_pool,pool_count_before;
    uint32_t ledger,record_count,pressure_bytes,release_count,verified_release_count;
    uint32_t original_called,original_returned,original_request,original_result,original_errno;
    uint32_t current_phase,current_index,bound_reached,ledger_free_called,ledger_free_returned;
    uint32_t ledger_free_verified,bypass_calls;
    struct pnmp_record ledger_record;
    struct pnmp_phase phases[6];
};
extern volatile struct pnmp_state pnmp_cm24;
void *pnmp_archive_allocate(uint32_t);
void *pnmp_pressure_allocate(uint32_t,uint32_t);
void pnmp_original_return_observed(void *);
void pnmp_before_ledger_release(void);
void pnmp_after_ledger_release(void);
__attribute__((noreturn)) void pnmp_terminal(void);
#endif
