/* Freestanding caller of existing allocator services, for isolated ARM tests. */
#include <stdint.h>

typedef void *(*allocate_fn)(uint32_t);
typedef void (*release_fn)(void *);
struct pn_heap_result {
    uint32_t magic, version, mode, request_bytes;
    uint32_t failures, allocations, frees, live, alignment4_only;
    uint32_t probe_pointer, returned;
};

/* Observer reads at this ordinary function entry; it never changes CPU state. */
__attribute__((noinline, noclone)) void pn_heap_observe(uint32_t stage)
{
    __asm__ volatile("" : : "r"(stage) : "memory");
}

static void *acquire(struct pn_heap_result *r, allocate_fn alloc, uint32_t size)
{
    void *p = alloc(size);
    if (p) {
        ++r->allocations;
        ++r->live;
        if ((uintptr_t)p & 3) ++r->failures;
        else if ((uintptr_t)p & 7) ++r->alignment4_only;
    }
    return p;
}

static void release(struct pn_heap_result *r, release_fn dealloc, void *p)
{
    if (p) { dealloc(p); ++r->frees; --r->live; }
}

static void fill(unsigned char *p, uint32_t bytes, unsigned char value)
{
    uint32_t i;
    for (i = 0; i < bytes; ++i) p[i] = value;
}

static uint32_t verify(const unsigned char *p, uint32_t bytes, unsigned char value)
{
    uint32_t i;
    for (i = 0; i < bytes; ++i) if (p[i] != value) return 1;
    return 0;
}

__attribute__((noinline)) uint32_t pn_native_heap_probe(
    struct pn_heap_result *r, allocate_fn alloc, release_fn dealloc, uint32_t mode)
{
    static const uint32_t sizes[] = {1, 7, 8, 31, 1024, 4096, 16384, 65536};
    unsigned char *blocks[8], *larger[4];
    uint32_t i;
    r->magic = 0x504e4850;
    r->version = 1;
    r->mode = mode;
    for (i = 0; i < 8; ++i) blocks[i] = 0;
    for (i = 0; i < 4; ++i) larger[i] = 0;
    pn_heap_observe(mode * 10);
    if (mode == 0) {
        for (i = 0; i < 8; ++i) {
            unsigned char *p = acquire(r, alloc, sizes[i]);
            if (!p) { ++r->failures; continue; }
            fill(p, sizes[i], (unsigned char)(i + 17));
            r->failures += verify(p, sizes[i], (unsigned char)(i + 17));
            release(r, dealloc, p);
        }
        pn_heap_observe(1);
    } else if (mode == 1) {
        for (i = 0; i < 8; ++i) {
            blocks[i] = acquire(r, alloc, 8192);
            if (!blocks[i]) { ++r->failures; goto cleanup; }
            fill(blocks[i], 8192, (unsigned char)(i + 31));
        }
        pn_heap_observe(11);
        for (i = 0; i < 8; i += 2) { release(r, dealloc, blocks[i]); blocks[i] = 0; }
        pn_heap_observe(12);
        for (i = 0; i < 4; ++i) {
            larger[i] = acquire(r, alloc, 12288);
            if (!larger[i]) { ++r->failures; goto cleanup; }
            fill(larger[i], 12288, (unsigned char)(i + 51));
        }
        pn_heap_observe(13);
        for (i = 1; i < 8; i += 2)
            r->failures += verify(blocks[i], 8192, (unsigned char)(i + 31));
        for (i = 0; i < 4; ++i)
            r->failures += verify(larger[i], 12288, (unsigned char)(i + 51));
cleanup:
        for (i = 0; i < 8; ++i) release(r, dealloc, blocks[i]);
        for (i = 0; i < 4; ++i) release(r, dealloc, larger[i]);
        pn_heap_observe(14);
    } else if (mode == 2 || mode == 3) {
        unsigned char *p = acquire(r, alloc, r->request_bytes);
        r->probe_pointer = (uintptr_t)p;
        if (mode == 2) {
            if (!p || r->request_bytes < 8192) ++r->failures;
            else {
                /* Touch both ends, bounded independently of requested size. */
                fill(p, 4096, 0x5a);
                fill(p + r->request_bytes - 4096, 4096, 0xa5);
                r->failures += verify(p, 4096, 0x5a);
                r->failures += verify(p + r->request_bytes - 4096, 4096, 0xa5);
            }
        } else if (p) ++r->failures; /* expected no-fitting-block result */
        pn_heap_observe(mode * 10 + 1);
        release(r, dealloc, p);
        pn_heap_observe(mode * 10 + 2);
    } else ++r->failures;
    if (r->live) ++r->failures;
    r->returned = 1;
    return r->failures;
}
