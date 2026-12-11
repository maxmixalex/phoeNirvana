/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_OUTER_RETURN_H
#define PHOE_CM24_OUTER_RETURN_H
#include <stdint.h>
enum { PNOUT_ERR_CONTEXT=-5901, PNOUT_ERR_GATEWAY=-5902, PNOUT_ERR_RELEASE=-5903,
       PNOUT_ERR_HEAP=-5904, PNOUT_ERR_LOCKS=-5905, PNOUT_ERR_RESTART=-5906 };
struct pnret_cm24_outer_receipt {
    uint32_t magic,stage,task,ttbr,gateway_calls,sequence;
    int32_t result,shutdown_status;
    uint32_t physical_state,heap_live,locks_live,controller,nand,proof;
    uint32_t restart_requested,watchdog_stack,cleanup_mask;
    int32_t terminate_status,delete_status,free_status;
};
extern struct pnret_cm24_outer_receipt pnret_cm24_outer_receipt;
int32_t pnret_cm24_outer_close(struct pnret_cm24_outer_receipt *);
void pnret_cm24_outer_entry(void);
#endif
