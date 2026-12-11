/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_TEMP_OWNER_H
#define PHOE_CM24_TEMP_OWNER_H
#include "cm24_namespace.h"

enum pnft_phase { PNFT_IDLE=0,PNFT_ARMED=1,PNFT_HELD=2,PNFT_CLOSING=3,
                  PNFT_PUBLISH=4,PNFT_DONE=5 };
enum pnft_result { PNFT_OK=0,PNFT_CONTEXT=-5901,PNFT_IDENTITY=-5902,
                   PNFT_PATH=-5903,PNFT_CLOSE=-5904 };
struct pnft_identity {
    uint32_t descriptor,vfs_descriptor,vfs_record,mount,generation,driver_slot;
    uint32_t entry,object,table,drive_handle,owner,REL_mode,POSIX_flags;
};
struct pnft_cm24_state {
    uint32_t active,phase,owner,drive,table,mount,generation;
    int32_t descriptor,result,close_status;
    uint32_t close_calls,canonical_calls,rejected,owner_passes;
    uint32_t last_entry,last_task,last_cpsr,identity_checks,identity_failures;
    struct pnft_identity identity;
    char canonical[256];
};
extern volatile struct pnft_cm24_state pnft_cm24;

/* Requires the real acquired queue/list/drive lease. Arm installs enforcement
 * before exclusive create; bind then pins the ACTUAL descriptor chain. It does
 * not manufacture a file or infer identity from a name, inode or fingerprint.
 * This remains an opt-in candidate; direct lower filesystem/management clients
 * and complete concurrent wait/wake are not certified by these callsites.
 */
int pnft_cm24_describe(struct pnns_cm24_lease *,int32_t,struct pnft_identity *);
int pnft_cm24_arm(struct pnns_cm24_lease *,const char *);
int pnft_cm24_bind(struct pnns_cm24_lease *,int32_t);
int pnft_cm24_drop_descriptor(struct pnns_cm24_lease *);
int pnft_cm24_disarm(struct pnns_cm24_lease *);
int pnft_cm24_entry(struct pnns_cm24_lease *,uint32_t,uint32_t);
int pnft_cm24_archive_ready(const char *);
int pnft_cm24_canonical_open(const char *,uint32_t,char *);
int pnft_cm24_canonical_delete(const char *,uint32_t,char *);
int pnft_cm24_canonical_rename_source(const char *,uint32_t,char *);
int pnft_cm24_canonical_rename_target(const char *,uint32_t,char *);
#endif
