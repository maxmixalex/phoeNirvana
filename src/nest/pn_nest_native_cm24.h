/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_NATIVE_CM24_H
#define PHOE_NEST_NATIVE_CM24_H
#include "cm24_namespace.h"
struct pnnest_native_report {
    uint32_t active,direction,visited,copied,conflicts,skipped,pending;
    uint32_t source_sequence,target_sequence,lower_expected,lower_calls;
    uint32_t notice_pending,return_ready;
    int result,lower_status;
    uint32_t setup_created,setup_pending;
    int setup_result,return_choice;
    uint32_t admission_refused;
    uint32_t moved,recovery_pending;
};
extern struct pnnest_native_report pnnest_native_cm24;
/* ASCII UI literals share a bounded, ephemeral UTF-16 conversion. No heap or
 * permanent buffer is added; Chinese text remains the exact wide literal. */
const uint16_t*pnnest_cm24_english(uint16_t buffer[192],const char*);
int pnnest_cm24_after_mount(struct pnns_cm24_lease *);
int pnnest_cm24_before_return(struct pnns_cm24_lease *);
int pnnest_cm24_startup_result(int);
/* Calls the original first-UI initializer before consuming a queued notice. */
void pnnest_cm24_home_ready(void);
/* Calls the original logger level initializer before the component policy. */
void pnnest_cm24_log_levels(uint32_t);
/* Single exact original varargs callsite; ARM register/stack forwarding. */
void pnnest_cm24_stream_log(void);
/* Trusted BootRecovery may register one ARM callback in its own RX extent.
 * No callback runs before original Home initialization or with a Nest lease. */
int pnnest_cm24_set_home_notice(void (*)(void));
struct pnnest_stage_report {
    uint32_t attempts,renamed,kind,bytes;
    int result;
};
extern struct pnnest_stage_report pnnest_stage_cm24;
int pnnest_cm24_stage_selection(const char *,uint32_t,uint32_t);
void pnnest_cm24_context_menu(void *,void *);
void pnnest_cm24_move_activate(void *,uint32_t,uint32_t);
/* Original boot-recovery lower observers forward here when this optional
 * module is linked. This preserves true EOF versus native wrapper errors. */
void pnnest_cm24_directory_event(uint32_t,int32_t);
#endif
