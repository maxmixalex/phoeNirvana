/* SPDX-License-Identifier: MIT */
#ifndef PHOE_BOOT_RECOVER_H
#define PHOE_BOOT_RECOVER_H
#include <stdint.h>
#include "pn_save_replace.h"

enum pnbr_result {
    PNBR_OK=0, PNBR_ENTRY=0, PNBR_END=1, PNBR_PENDING_SAVE=2,
    PNBR_ARGUMENT=-6001, PNBR_DIRECTORY=-6002, PNBR_RECOVERY=-6003,
    PNBR_NAME=-6004, PNBR_LIMIT=-6005, PNBR_ORPHAN=-6006,
    PNBR_CONTEXT=-6007, PNBR_LEASE=-6008, PNBR_RELEASE=-6009
};
#define PNBR_DEPTH 128u
#define PNBR_ENTRY_LIMIT 1000000u
#define PNBR_DIRECTORY_LIMIT 16384u

struct pnbr_entry { char name[PNSV_PATH_BYTES]; uint32_t attributes; };
/* One live native iterator at most. first(END) owns no iterator. After a
 * successful first, next(END) still owns it, until close returns OK. Any error
 * stops the traversal immediately: neither a second read nor speculative
 * cleanup can turn an uncertain I/O result into successful completion.
 *
 * The adapter must distinguish real end-of-directory from every I/O error.
 * POSIX readdir(NULL)/errno and the unmodified CM24 NU -3024 status alone do
 * not satisfy that contract. recover runs before opening that directory and
 * must durably repair its existing immutable publication intent, or fail.
 *
 * The caller owns the entire namespace for the duration. Child recovery may
 * modify files inside that child, never names of its parent directory.
 * This core allocates no heap and assumes no scheduler, lease, or durability.
 */
struct pnbr_api {
    int (*recover)(void *,const char *directory);
    int (*first)(void *,const char *directory,struct pnbr_entry *);
    int (*next)(void *,struct pnbr_entry *);
    int (*close)(void *);
};
struct pnbr_walk {
    uint32_t directories,entries,scans,closed,recovered,absent,orphans;
    uint32_t depth,max_depth,iterator_open,finished;
    int32_t result,callback_status;
    char path[PNSV_PATH_BYTES],after[PNSV_PATH_BYTES],best[PNSV_PATH_BYTES];
    uint16_t lengths[PNBR_DEPTH];
    struct pnbr_entry entry;
};
/* A temporary with no remaining publication intent is not a committed save.
 * This separate outcome authorizes neither publication nor removal. Its
 * original name and bytes stay untouched, for explicit user recovery.
 * The count is unique per visited directory, not per parent rescan. */
struct pnbr_pending { uint32_t files; char first[PNSV_PATH_BYTES]; };
/* Walks the writable A root, independently of the late Documents path global.
 * Parent directories are rescanned after each child, in unsigned-byte lexical
 * order. Only path lengths are stacked, so arbitrary legal path depth does not
 * consume the native 30-entry file table. Bounded limits fail explicitly.
 * Reserved leftover temporary/backup names without a resolved journal are
 * preserved and reported; no unowned file is automatically deleted.
 */
int pnbr_walk_root(const struct pnbr_api *,void *,struct pnbr_walk *);
/* Opt-in pending-save inspection. Every directory still completes exact
 * journal recovery and enumeration; any unknown backup, leftover intent,
 * malformed name, read/close error or limit remains fatal. PNBR_PENDING_SAVE
 * is returned only after the entire walk ends with no live iterator. */
int pnbr_walk_root_pending(const struct pnbr_api *,void *,struct pnbr_walk *,struct pnbr_pending *);
#endif
