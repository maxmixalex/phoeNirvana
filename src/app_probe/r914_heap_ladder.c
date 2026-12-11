/* Ordinary public malloc/free only. No pool globals, scheduler or file access. */
#include <stdint.h>
#include "r914_heap_ladder.h"
extern void *pn_malloc(uint32_t);
extern void pn_free(void *);

int pn_heap_ladder(uint32_t limit, struct pn_heap_result *r) {
    static const uint32_t sizes[] = {
        1, 7, 8, 31, 1024, 4096, 16384, 65536, 131072, 262144, 524288
    };
    r->limit = limit; r->attempted = 0; r->completed = 0; r->null_bytes = 0;
    r->alignment4_only = 0; r->invalid_alignment = 0;
    r->pattern_errors = 0; r->live = 0;
    if (limit != 65536 && limit != 131072 && limit != 262144 && limit != 524288)
        return 3;
    for (unsigned i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i) {
        uint32_t n = sizes[i];
        if (n > limit) break;
        ++r->attempted;
        uint8_t *p = pn_malloc(n);
        if (!p) { r->null_bytes = n; return 1; }
        r->live = 1;
        if ((uintptr_t)p & 3) {
            ++r->invalid_alignment;
            pn_free(p); r->live = 0; return 4;
        }
        if ((uintptr_t)p & 7) ++r->alignment4_only;
        /* Volatile byte operations check the actual complete owned allocation. */
        volatile uint8_t *v = p;
        for (uint32_t j = 0; j < n; ++j) v[j] = (uint8_t)(j ^ (i * 37u + 19u));
        for (uint32_t j = 0; j < n; ++j)
            if (v[j] != (uint8_t)(j ^ (i * 37u + 19u))) ++r->pattern_errors;
        pn_free(p); r->live = 0;
        if (r->pattern_errors) return 2;
        ++r->completed;
    }
    return 0;
}
