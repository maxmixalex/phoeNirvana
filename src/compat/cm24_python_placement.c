/* Optional CM24 Python backing placement. The native DMC owns all allocation,
 * split, merge and free operations. This adapter changes only its search cursor,
 * while holding the SAME native pool protection used by DMC. Protection is
 * released before calling DMC: TCT_Protect is not recursively lockable.
 *
 * A preemption after release can change the chosen extent. This is a hint, not
 * an atomic reservation, and native allocation/failure remains authoritative.
 */
#include <stdint.h>
#include "python-arena-config.h"

#define PSMEM 0x11482568u
#define CURRENT_THREAD (*(volatile uint32_t *)0x1149a060u)
#define ALLOCATE ((int (*)(void *, void **, uint32_t, uint32_t))0x103a9404u)
#define CHECK_STACK ((void (*)(void))0x1042bf50u)
#define PROTECT ((void (*)(void *))0x1042c188u)
#define UNPROTECT ((void (*)(void))0x1042c1f0u)

/* These are endpoint counters, not live ownership or a GC high-water mark. */
volatile uint32_t pnpy_placement_stats[16];
enum {
    CALLS, HINTS, ALREADY_BEST, BYPASSES, UNAVAILABLE_SCANS, SCANNED_NODES,
    LAST_HEAD, LAST_SELECTED, LAST_REQUEST, LAST_FREE_BEFORE, LAST_FREE_AFTER,
    LAST_STATUS, NO_MEMORY, OTHER_ERROR, LOWEST_FREE_AFTER, COMPLETED
};

static int bounded(uint32_t p, uint32_t start, uint32_t end, uint32_t bytes)
{
    return !(p & 3u) && p >= start && p <= end && bytes <= end-p;
}

/* Return zero on malformed, overlong, or contradictory input. A complete
 * validated scan is required before the cursor can change. */
uint32_t pnpy_choose_extent(volatile uint32_t *pool, uint32_t bytes)
{
    uint32_t start=pool[8], size=pool[9], end=start+size, head=pool[13];
    uint32_t at=head, best=0, best_bytes=0xffffffffu, total=0, seen=0;
    if (start < 0x10000000u || end > 0x12000000u || end <= start ||
        !bounded(head,start,end,24u)) return 0;
    do {
        if (++seen > PNPY_PLACEMENT_NODE_LIMIT || !bounded(at,start,end,24u)) return 0;
        volatile uint32_t *node=(volatile uint32_t *)(uintptr_t)at;
        uint32_t next=node[4], previous=node[5], physical_next=node[0], physical_previous=node[1];
        if (node[3] != PSMEM || node[2] > 1u ||
            !bounded(next,start,end,24u) || !bounded(previous,start,end,24u) ||
            ((volatile uint32_t *)(uintptr_t)next)[5] != at ||
            ((volatile uint32_t *)(uintptr_t)previous)[4] != at ||
            !bounded(physical_next,start,end,16u) || !bounded(physical_previous,start,end,16u) ||
            ((volatile uint32_t *)(uintptr_t)physical_next)[1] != at ||
            ((volatile uint32_t *)(uintptr_t)physical_previous)[0] != at) return 0;
        if (node[2]) {
            uint32_t stop=node[0];
            if (stop <= at+16u || stop > end || (stop & 3u)) return 0;
            uint32_t payload=stop-at-16u;
            if (payload > size-total) return 0;
            total+=payload;
            if (payload >= bytes && payload < best_bytes) {
                best=at; best_bytes=payload;
            }
        } else if (at != end-24u || node[0] != start) {
            /* Native free rings contain the end sentinel, not allocated nodes. */
            return 0;
        }
        at=next;
    } while (at != head);
    if (total != pool[11]) return 0;
    pnpy_placement_stats[SCANNED_NODES]+=seen;
    return best;
}

int pnpy_place_allocate(void *original, void **out, uint32_t bytes, uint32_t suspend)
{
    volatile uint32_t *pool=(volatile uint32_t *)original;
    uint32_t thread=CURRENT_THREAD;
    ++pnpy_placement_stats[CALLS];
    pnpy_placement_stats[LAST_REQUEST]=bytes;
    /* No nested native protection. Preserve all ineligible calls verbatim. */
    if ((uint32_t)(uintptr_t)original != PSMEM || suspend ||
        bytes < 524288u || bytes > 1048576u || (bytes & 3u) ||
        pool[5] != 0x44594e41u || pool[6] != 0x454d5350u || pool[7] != 0x4du ||
        (!thread && pool[3]) ||
        (thread && (*(volatile uint32_t *)(uintptr_t)(thread+56u)))) {
        ++pnpy_placement_stats[BYPASSES];
        return ALLOCATE(original,out,bytes,suspend);
    }
    CHECK_STACK();
    PROTECT((void *)(uintptr_t)(PSMEM+12u));
    uint32_t before=pool[11], head=pool[13], selected=pnpy_choose_extent(pool,bytes);
    pnpy_placement_stats[LAST_FREE_BEFORE]=before;
    pnpy_placement_stats[LAST_HEAD]=head;
    pnpy_placement_stats[LAST_SELECTED]=selected;
    if (selected) {
        if (selected != head) {
            pool[13]=selected;
            ++pnpy_placement_stats[HINTS];
        } else ++pnpy_placement_stats[ALREADY_BEST];
    } else ++pnpy_placement_stats[UNAVAILABLE_SCANS];
    UNPROTECT();
    int status=ALLOCATE(original,out,bytes,suspend);
    uint32_t after=pool[11];
    pnpy_placement_stats[LAST_FREE_AFTER]=after;
    pnpy_placement_stats[LAST_STATUS]=(uint32_t)status;
    if (!pnpy_placement_stats[COMPLETED] || after < pnpy_placement_stats[LOWEST_FREE_AFTER])
        pnpy_placement_stats[LOWEST_FREE_AFTER]=after;
    ++pnpy_placement_stats[COMPLETED];
    if (status == -32) ++pnpy_placement_stats[NO_MEMORY];
    else if (status) ++pnpy_placement_stats[OTHER_ERROR];
    return status;
}
