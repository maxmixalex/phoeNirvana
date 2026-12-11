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
};
extern struct pnnest_native_report pnnest_native_cm24;
int pnnest_cm24_after_mount(struct pnns_cm24_lease *);
int pnnest_cm24_before_return(struct pnns_cm24_lease *);
int pnnest_cm24_startup_result(int);
/* Original boot-recovery lower observers forward here when this optional
 * module is linked. This preserves true EOF versus native wrapper errors. */
void pnnest_cm24_directory_event(uint32_t,int32_t);
#endif
