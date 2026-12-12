/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_STOCK31_H
#define PHOE_NEST_STOCK31_H
#include "pn_nest_stock31_protocol.h"
#include "vendor/7zip/Sha256.h"

#define PNNS_ABSENT ((int32_t)-3024)
#define PNNS_EXISTS ((int32_t)-3025)
#define PNNS_CREATE_EXCLUSIVE 0x502u
#define PNNS_NATIVE_PATH_BYTES 256u
#define PNNS_NATIVE_MODE 0x100u
struct pnns_api {
 int32_t (*open)(uint32_t,const char *,uint32_t,uint32_t);
 int32_t (*read)(int32_t,void *,uint32_t);
 int32_t (*write)(int32_t,const void *,uint32_t);
 int32_t (*seek)(int32_t,int32_t,uint32_t);
 int32_t (*flush)(int32_t);
 int32_t (*close)(int32_t);
 int32_t (*rename)(const char *,const char *);
 int32_t (*mkdir)(const char *);
 int32_t (*find_first)(void *,const char *);
 int32_t (*find_close)(void *);
 int32_t (*attributes)(uint8_t *,const char *);
 int (*capacity)(const char *,uint32_t,uint32_t,uint32_t);
 /* Optional actual resident volume-qualified public flush plus lower finish.
  * A successful call alone never sets source_delete_allowed. */
 int (*commit_published)(int32_t);
 int32_t (*unlink)(const char *);
 int (*transaction)(uint32_t,const char *,uint32_t,uint32_t,uint32_t,const uint8_t *);
};
struct pnns_context {
 const struct pnns_api *api;
 int (*lease)(void *,uint32_t);
 void *owner;
 uint32_t epoch,busy,state,last_sequence,serial,total,written,verified;
 int32_t fd,native_status;
 uint32_t close_attempted;
 char root[PNNS_NATIVE_PATH_BYTES],target[PNNS_NATIVE_PATH_BYTES],temporary[PNNS_NATIVE_PATH_BYTES];
 uint8_t bounce[PNNEST_BUFFER_BYTES],digest[32];
 CSha256 expected,actual;
 uint32_t tree_active,tree_expected,tree_completed,tree_failed,cursor_live,cursor_close_attempted;
 char tree_target[PNNS_NATIVE_PATH_BYTES],tree_stage[PNNS_NATIVE_PATH_BYTES];
 uint32_t durable,recovery;
 CSha256 tree_digest;
};
/* Current-session source-retaining destination only. This does NOT implement
 * pnnest_io's persistent object/revision/transaction or deletion contract.
 * Trusted capsule setup supplies a verified canonical native directory root,
 * ending in backslash, beneath an authorized documents directory. No guest
 * request can bind/change a root. The bound root and file names use validated
 * UTF-8 with interior spaces. Nested targets are
 * permitted only inside a newly and exclusively created current-session tree.
 * Existing directory trees are never merged or replaced.
 *
 * The actual resident must block WRITE/SYNC/SHUTDOWN for the entire interval
 * pnns_blocks_storage() is true. PNR_READ is permitted only because its pinned
 * pnr3_read path does not close/unmount/recover the filesystem. The same live
 * epoch/exclusive-owner lease is checked before and after each native call.
 * This pins a real descriptor while streaming, without inventing durable IDs.
 *
 * Each WRITE and VERIFY handles at most 1 KiB. VERIFY first flushes and reads
 * back the same descriptor; it closes before no-replace rename. After rename,
 * VERIFY repeats exact-length SHA-256 readback from the target descriptor.
 * A physical resident binding keeps that descriptor writable and invokes its
 * qualified same-volume commit after post-publication readback and before
 * checked close. Logical/unsupported bindings retain their weak behavior.
 * Completed copies return PENDING_DURABILITY, never permission to delete.
 * No unlink, arbitrary native handle, physical access or crash recovery API.
 * Uncertain I/O faults retain the file and prevent instance reuse. CANCEL
 * closes once and retains incomplete temporary files. No automatic cleanup.
 */
int pnns_bind(struct pnns_context *,const struct pnns_api *,const char *resolved_root,
              uint32_t,int (*lease)(void *,uint32_t),void *);
/* Trusted resident-only transition between fixed captured roots. Refuses an
 * active stream, cursor, tree, durable cleanup or any lost/faulted lease. */
int pnns_select_root(struct pnns_context *,const char *);
int pnns_request(struct pnns_context *,struct pnns_request *);
int pnns_blocks_storage(const struct pnns_context *);
const struct pnns_api *pnns_cm31_api(void);
/* Provided by the actual resident configuration; a component fixture supplies
 * its independently created volume size. Never derived from guest requests. */
uint32_t pnnest_stock31_bound_volume_bytes(void);
#endif
