#ifndef PHOE_CONTAINER_PROMOTE_H
#define PHOE_CONTAINER_PROMOTE_H
#include <stdint.h>
/* Only ordinary file names; no disk, mount, runtime or device transition. */
/* NavNet remote / is the stock Documents namespace, unlike libc / below. */
#define PNI_STAGE "/documents/phoe-os.pnsc.tns"
#define PNI_TARGET "/phoe-os.pnsc"
#define PNI_BACKUP "/phoe-os.previous.pnsc.tns"
enum pni_file { PNI_ABSENT=0, PNI_NEW=1, PNI_OLD=2 };
enum pni_result { PNI_OK=0, PNI_ARGUMENT=-5601, PNI_INTENT=-5602,
    PNI_CONFLICT=-5603, PNI_RENAME=-5604, PNI_VERIFY=-5605 };
struct pni_io {
    /* 1 only after exact persistent intent and no-replace probe checks. */
    int32_t (*intent)(void *);
    /* Full header/identity/length/SHA256/EOF/error/close check, or negative. */
    int32_t (*inspect)(void *,const char *);
    /* Ordinary rename, only after actual no-replace behavior was probed. */
    int32_t (*rename)(void *,const char *,const char *);
};
struct pni_report { uint32_t intent_checked, backup_attempted, promote_attempted,
    old_backup_verified, new_target_verified; int32_t result; };
/* Fresh mode requires an absent target and never opens or moves BACKUP.
 * Existing mode preserves exactly the expected old bytes as BACKUP. The
 * backup is never overwritten/deleted. No in-place upgrade or user migration.
 * An error after a rename may have changed namespace: rerun from a new set of
 * complete inspections; do not retry a callback in the failed invocation.
 * These states address process interruption. Atomic power-loss durability and
 * exclusion of unrelated writers require separate native qualification. */
int32_t pni_promote(const struct pni_io *,void *,uint32_t preserve_old,struct pni_report *);
#endif
