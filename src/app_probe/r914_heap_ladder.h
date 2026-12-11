#ifndef PN_R914_HEAP_LADDER_H
#define PN_R914_HEAP_LADDER_H
#include <stdint.h>
struct pn_heap_result {
    uint32_t limit, attempted, completed, null_bytes;
    uint32_t alignment4_only, invalid_alignment, pattern_errors, live;
};
/* 0 = completed, 1 = ordinary NULL, 2 = pattern, 3 = limit, 4 = alignment. */
int pn_heap_ladder(uint32_t limit, struct pn_heap_result *result);
#endif
