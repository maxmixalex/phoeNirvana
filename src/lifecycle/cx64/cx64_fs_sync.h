/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CX64_FS_SYNC_H
#define PHOE_CX64_FS_SYNC_H
#include <stdint.h>

enum pnfs_result {
    PNFS_OK=0, PNFS_CONTEXT=-5501, PNFS_VFS_LOCK=-5502,
    PNFS_MOUNT=-5503, PNFS_DRIVER=-5504, PNFS_DRIVE_LOCK=-5505,
    PNFS_DRIVE_STATE=-5506, PNFS_COMMIT=-5507,
    PNFS_DRIVE_RELEASE=-5508, PNFS_VFS_RELEASE=-5509
};
struct pnfs_cx64_receipt {
    uint32_t task,mount,drive,volume,handle;
    int32_t lock_status,list_lock,drive_lock,list_release,commit_status,drive_release,vfs_release,result;
    uint32_t commit_called,release_fault;
};

/* Exact CX64 native task only. Synchronously commit the complete mounted A:
 * REL volume using its existing lock order. Does not unmount, close a caller's
 * file, stop clients or restart. 0 means all checked calls completed; every
 * nonzero result must block save publication/restart. The receipt is replaced
 * on each call. Namespace durability additionally depends on the runtime's
 * verified lower-flush status-propagation patch and qualified outer barrier.
 */
int32_t pnfs_cx64_sync(struct pnfs_cx64_receipt *receipt);
#endif
