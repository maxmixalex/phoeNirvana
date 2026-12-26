/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CM24_FILE_IO_H
#define PHOE_CM24_FILE_IO_H
#include "pn_save_replace.h"

/* Original POSIX calls convert /path to A:\\path in 256-byte native buffers.
 * Account for both drive bytes and NUL before invoking those calls. The wire
 * intent still retains its original 256-byte path field. */
#define CM24_CANONICAL_PATH_MAX_BYTES (PNSV_PATH_BYTES-3u)

/* Original OS 6.4.0.74 ARM ABI. This is NOT newlib's struct stat. */
struct cm24_nuc_stat {
    uint16_t dev;
    uint32_t ino, mode;
    uint16_t nlink, uid, gid, rdev;
    uint32_t bytes, atime, mtime, ctime;
};

struct cm24_file_api {
    int32_t (*stat)(const char *, struct cm24_nuc_stat *);
    int32_t (*open)(const char *, uint32_t, uint32_t);
    int32_t (*read)(int32_t, void *, uint32_t);
    int32_t (*write)(int32_t, const void *, uint32_t);
    int32_t (*close)(int32_t);
    int32_t (*rename)(const char *, const char *);
    int32_t (*unlink)(const char *);
    int32_t *(*errno_addr)(void);
};
extern const struct cm24_file_api cm24_native_file_api;
extern const struct pnsv_io cm24_file_io;

/* The caller owns this context and must provide ACTUAL exclusive access to the
 * complete directory, including ordinary UI and USB writers. Init acquires no
 * lock, stops no task and proves no ownership. The sync callback must durably
 * order file content AND directory metadata. No stream fflush substitution.
 *
 * Use absolute Unix-style directory names ("/documents", not "A:\\..."). Paths
 * passed through pnsv_io are either direct basenames or canonical absolute
 * names immediately inside that directory. Dot aliases, nested paths, colon,
 * backslash and control characters are rejected before an OS call.
 *
 * The pinned native addresses only apply after the integration has verified
 * the paired OS build and guest class and normal OS task/filesystem context. This adapter
 * neither launches a task nor installs a runtime. api is injectable for host
 * component tests; passing a test table never establishes native execution.
 *
 * Any uncertain I/O error latches faulted. Further public callbacks then fail
 * without touching the filesystem. Recovery needs a newly verified healthy
 * filesystem instance, NOT clearing this latch and retrying on the same one.
 */
struct cm24_file_owner {
    const struct cm24_file_api *api;
    int (*durable_sync)(void *);
    void *sync_owner;
    char directory[PNSV_PATH_BYTES];
    uint32_t faulted, open_descriptors, opened, closed;
    int32_t last_native_status, last_errno;
};

int cm24_file_owner_init(struct cm24_file_owner *, const struct cm24_file_api *,
                         const char *directory, int (*durable_sync)(void *), void *);
/* Closed staging-file read between leases: exact size/EOF/close and metadata
 * checks supply a comparison value, not atomicity or foreign-writer exclusion.
 * The publisher must recheck under its actual namespace ownership. */
int cm24_file_observe(struct cm24_file_owner *,const char *,struct pnsv_fingerprint *);
#endif
