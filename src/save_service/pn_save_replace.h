#ifndef PHOE_SAVE_REPLACE_H
#define PHOE_SAVE_REPLACE_H
/* SPDX-License-Identifier: MIT
 * Recoverable ordinary-file publication using no-replace rename.
 * No device access, allocator, OS patch, or implied durability implementation.
 */
#include <stdint.h>

#define PNSV_PATH_BYTES 256u
#define PNSV_INTENT_BYTES 348u
#define PNSV_INTENT_NAME ".pn34-save.intent"
#define PNSV_TEMP_SUFFIX ".pn34tmp.tns"
#define PNSV_BACKUP_SUFFIX ".pn34bak.tns"

/* Startup treats these basenames as unpublished recovery state. New saves
 * must reject them before reserving a temporary, or a successful save would
 * itself prevent the next startup. Existing intents remain recoverable: this
 * admission check is not applied while decoding an older intent. */
int pnsv_reserved_name(const char *name,uint32_t bytes);

enum pnsv_result {
    PNSV_OK = 0, PNSV_ABSENT = 1,
    PNSV_INVALID = -5101, PNSV_IO = -5102, PNSV_BUSY = -5103,
    PNSV_CORRUPT = -5104, PNSV_CONFLICT = -5105
};

struct pnsv_fingerprint { uint32_t bytes; uint8_t sha256[32]; };

/* All callbacks are synchronous under one exclusive namespace owner. An I/O
 * failure can occur before OR after its effect. No callback is retried in the
 * same attempt. Only a new healthy filesystem instance may call recover.
 *
 * fingerprint: OK with exact byte length/SHA-256, ABSENT only for ENOENT;
 * all other failures must be IO. It must not follow aliases outside the owner.
 * read_intent: exactly PNSV_INTENT_BYTES; wrong/trailing size is CORRUPT.
 * create_intent: exclusive creation; existing names are BUSY, never truncated.
 * rename: atomic no-replace namespace move, never unlink-then-rename.
 * sync: successful return means all prior content AND directory updates are
 * durable and ordered. A file fflush alone does not meet this contract.
 *
 * The integration must keep path resolution/current directory stable, exclude
 * other writers, and stop user file I/O after an uncertain storage failure.
 */
struct pnsv_io {
    int (*fingerprint)(void *, const char *, struct pnsv_fingerprint *);
    int (*read_intent)(void *, const char *, void *, uint32_t);
    int (*create_intent)(void *, const char *, const void *, uint32_t);
    int (*rename)(void *, const char *, const char *);
    int (*remove)(void *, const char *);
    int (*sync)(void *);
};

/* The fully serialized/closed temporary name is target+PNSV_TEMP_SUFFIX.
 * Call recover for the same directory's journal before creating a new temp.
 * The journal and all three names must have exactly the same directory.
 * Publication verifies identities, persists one immutable intent, moves the
 * previous target to its backup, publishes, then removes owned recovery files.
 * OK is returned only after final synchronization. Any other result preserves
 * the caller's dirty-document flag and requires recovery/error handling.
 */
int pnsv_publish(const struct pnsv_io *, void *, const char *journal,
                 const char *target);

/* No external generation/volatile process state is consulted. An interrupted
 * valid intent completes the checked publication; unexpected identities are
 * reported and never overwritten/deleted. ABSENT means there was no intent.
 * Invalid/torn intents are never automatically removed.
 */
int pnsv_recover(const struct pnsv_io *, void *, const char *journal);
#endif
