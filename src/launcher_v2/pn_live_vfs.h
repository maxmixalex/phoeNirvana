/* SPDX-License-Identifier: MIT
 * Ordinary-PRG handoff for an independently selected stock VFS ABI.
 * A past snapshot or successful header read is never an ownership token.
 */
#ifndef PN_LIVE_VFS_H
#define PN_LIVE_VFS_H
#include <stdint.h>
#include "pn_compressed_launch.h"

enum pnl_live_error {
    PNL_LIVE_ARGUMENT=-5301, PNL_LIVE_CPU=-5302, PNL_LIVE_CODE=-5303,
    PNL_LIVE_MAPPING=-5304, PNL_LIVE_TASK=-5305, PNL_LIVE_STACK=-5306,
    PNL_LIVE_MOUNT=-5307, PNL_LIVE_REFERENCES=-5308, PNL_LIVE_HANDLES=-5309,
    PNL_LIVE_LOCK=-5310, PNL_LIVE_PREEMPTION=-5311, PNL_LIVE_UNMOUNT=-5312,
    PNL_LIVE_DETACH=-5313, PNL_LIVE_REMOUNT=-5314, PNL_LIVE_RETURN=-5315,
    PNL_LIVE_LOGGER=-5316
};
struct pnl_live_cpu { uint32_t cpsr,sp,control,ttbr,dacr; };
/* Caller-owned observations only. None of these fields grants admission. */
struct pnl_live_context {
    struct pnl_live_cpu entry;
    uint32_t stage,detail,task,stack_low,stack_high,old_preemption;
    uint32_t drive,volume,table,table_mutex,list_mutex,serial_mutex;
    uint32_t unmount_called,unmount_status,detached_verified;
    uint32_t remount_called,remount_status,restored_verified;
    int32_t error;
#ifdef PNL_LOG_CLOSE
    uint32_t log_worker,log_paused,log_resumed;
#endif
};
void pnl_live_cpu_read(struct pnl_live_cpu *);
uint32_t pnl_live_interrupts(uint32_t); /* exact old I/F bits, not old bool */
uint32_t pnl_live_preemption(uint32_t); /* original native 8/10 API */
int32_t pnl_live_unmount(void);        /* original VFS unmount("A") */
int32_t pnl_live_mount(void);          /* original VFS mount existing fx000 */
int pnl_live_memory_read(const struct pnl_live_cpu *,uint32_t,void *,uint32_t);
int32_t pnl_live_validate(struct pnl_live_context *,uint32_t attached,
                          uint32_t same_owner,uint32_t check_code);
int32_t pnl_live_begin(struct pnl_live_context *);
void pnl_live_restore(struct pnl_live_context *);
__attribute__((noreturn)) void pnl_live_uncertain(struct pnl_live_context *,int32_t,uint32_t);
int pnl_live_enter(const struct pn_compressed_handoff *,struct pn_quiesce_diagnostic *);
#ifdef PN_LAUNCH_ANIMATION
struct pnla_state;
int pnl_validate_container_progress(const char *,uint8_t *,uint32_t,
                                    const uint8_t [32],struct pnla_state *);
#endif
int pnl_validate_container(const char *,uint8_t *,uint32_t,const uint8_t[32]);
int pnl_control_irqs_exact(int);
#endif
