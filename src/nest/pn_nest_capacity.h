/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NEST_CAPACITY_H
#define PHOE_NEST_CAPACITY_H
#include <stdint.h>
typedef int32_t pnnest_capacity_api(uint16_t,uint8_t *,uint16_t *,uint32_t *,uint32_t *);
/* Original REL slot23: CM24 0x104caed4; stock31 0x10395410.
 * The caller supplies its actual verified slot, REL drive handle, canonical
 * native root and mounted-volume byte bound, holding the namespace lease.
 * A: is letter index zero, NOT necessarily REL handle zero. Use the verified
 * live mount's +22 uint16 handle; a separately owned native REL_mount(0,0)
 * service may use zero only under its existing mount/configuration contract.
 * This helper accepts only the already-qualified A: namespace; it does not resolve
 * a POSIX path, infer a drive from cwd, acquire ownership, or qualify a callback.
 * Caller must recheck actual root/mount/slot/lease identity before AND after.
 * Unknown close/release/owner state stays terminal even if this returns zero.
 *
 * Query ABI returns already-adjusted available clusters, including the native
 * subtraction of up to 26 reserve clusters. Never add that reserve back.
 * Geometry/counters must fit the independently bound volume, not file sizes.
 * Only valid insufficient capacity returns PNNEST_NO_SPACE. Native query error
 * returns IO; invalid geometry/counters returns CORRUPT; bad inputs INVALID.
 * Caller may soften NO_SPACE only before opening a handle or mutating anything.
 *
 * Zero bytes/files/directories still queries identity and counts, but permits
 * zero free space for a read-only source. A nonzero workload reserves
 * ceil(bytes/cluster)+3*files+4*directories+max(16,32768/cluster) clusters.
 * One cluster per file
 * covers aggregate rounding; two cover namespace/temporary metadata; four per
 * directory and at least 16 clusters / 32 KiB per transaction add slack.
 * This also exceeds the existing outer container's 22,528-byte journal extent.
 * Temporary publication
 * renames the same data, so it is not counted as a second payload copy. This is
 * admission headroom, not a proof of physical write amplification or durability.
 * Includes every directory created (the staging top-level directory too).
 * No allocations, persistent state, background work or filesystem writes.
 */
int pnnest_capacity_check(pnnest_capacity_api *,uint16_t rel_drive_handle,const char *canonical_root,
    uint32_t bound_volume_bytes,uint32_t bytes,uint32_t files,uint32_t directories);
#endif
