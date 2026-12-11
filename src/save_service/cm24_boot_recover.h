/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_BOOT_RECOVER_H
#define PHOE_CM24_BOOT_RECOVER_H
#include "pn_boot_recover.h"
#include "cm24_file_io.h"
#include "cm24_namespace.h"
#include "cm24_fs_sync.h"

struct pnbr_cm24_receipt {
    uint32_t magic,stage,active,task,original_init_calls;
    int32_t original_init_status,result,lease_status,release_status;
    uint32_t ready_bits_before,documents_initialized,logger_backing_before;
    uint32_t expected_lower,lower_calls,foreign_lower_calls;
    int32_t lower_status,last_nu_status,last_recovery_status;
    uint32_t native_cursor_active,cursor_first_calls,cursor_next_calls,cursor_close_calls;
    uint32_t lower_expected_sequence,completed,terminal_irq_masks;
    int32_t terminal_preemption_before;
    struct pnns_cm24_lease lease;
    struct pnfs_cm24_receipt sync;
    struct cm24_file_owner files;
    struct pnbr_walk walk;
    uint32_t dstat[0x134/4];
    char pattern[256],journal[256];
    uint32_t watchdog_feed_calls,native_path_rejections;
    struct pnbr_pending pending;
    uint32_t pending_notice_armed,pending_notice_shown;
};
extern struct pnbr_cm24_receipt pnbr_cm24;
int32_t pnbr_cm24_startup(uint32_t argument);
int32_t pnbr_cm24_find_first_lower(uint32_t,const char *,uint32_t,uint32_t,void *);
int32_t pnbr_cm24_find_next_lower(void *);
__attribute__((noreturn)) void pnbr_cm24_terminal(void);
#endif
