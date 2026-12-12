/* Bounded erase of an already prepared file-backed legacy log disk.
 *
 * The assembly entry reads the original prepared flag.  Initial creation
 * continues through the original erase loop, including its progress hook.
 * This helper owns no state: the FILE pointer and final commit belong to
 * the original adapter.  Native stdio still supplies all file I/O.
 */
#include <stdint.h>

#define FN(address, type) ((type)(uintptr_t)(address))
#define PAGE 2048u
#define PAGES_PER_BLOCK 64u
#define BLOCKS 16u
#define BACKING (*(void *volatile *)(uintptr_t)0x114fb63cu)

typedef int (*Seek)(void *, int32_t, int);
typedef uint32_t (*Transfer)(void *, uint32_t, uint32_t, void *);

int pnlog_erase_prepared(uint32_t first, uint32_t count) {
    if (first >= BLOCKS || !count || count > BLOCKS-first) return -1;
    uint8_t page[PAGE];
    uint32_t offset = first*PAGE*PAGES_PER_BLOCK;
    uint32_t pages = count*PAGES_PER_BLOCK;
    while (pages--) {
        if (FN(0x10424954u, Seek)(BACKING, (int32_t)offset, 0)) return -1;
        if (FN(0x10424760u, Transfer)(page, 1, PAGE, BACKING) != PAGE) return -1;
        unsigned i = 0;
        while (i < PAGE && page[i] == 0xff) ++i;
        if (i != PAGE) {
            for (i = 0; i < PAGE; ++i) page[i] = 0xff;
            /* An update stream requires a seek between reading and writing. */
            if (FN(0x10424954u, Seek)(BACKING, (int32_t)offset, 0)) return -1;
            if (FN(0x10424bf4u, Transfer)(page, 1, PAGE, BACKING) != PAGE) return -1;
        }
        /* Already erased pages still advance the original bounded progress. */
        FN(0x10338ee4u, void (*)(void))();
        offset += PAGE;
    }
    /* Required even with no new writes: preserve the adapter's flush, close,
     * reopen and error semantics, including any preceding buffered writes. */
    return FN(0x114f9ec4u, int (*)(int))(1);
}
