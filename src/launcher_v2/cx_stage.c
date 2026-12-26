/* SPDX-License-Identifier: MIT
 * First-generation CX staging, called by an ordinary stock application.
 * Read directly into a single aligned buffer. No NAND or interrupt commands.
 */
#include "cx_stage.h"
#include "pn_instance.h"

extern void* open_file(const char*, const char*);
extern int close_file(void*);
extern unsigned read_file(void*, unsigned, unsigned, void*);
extern int seek_file(void*, long, int);
extern long tell_file(void*);
extern void* stage_alloc(unsigned);
extern void stage_free(void*);

enum { RAM_BASE = 0x10000000, RAM_SIZE = 64u << 20, PAGE = 4096u, MAX_FILE = RAM_SIZE / 2 };
static int sibling(char path[256], const char* program, const char* name) {
    if (!program || !name)
        return 0;
    unsigned dir = 0, n = 0;
    for (; n < 256 && program[n]; n++) {
        char c = program[n];
        if (c == '/' || c == '\\')
            dir = n + 1;
        path[n] = c;
    }
    if (!dir || dir == n || n == 256)
        return 0;
    n = 0;
    while (n < 256 - dir && name[n]) {
        unsigned char c = (unsigned char)name[n];
        if (c < 32 || c == '/' || c == '\\' || c == ':')
            return 0;
        path[dir + n++] = (char)c;
    }
    if (n < 5 || n == 256 - dir || name[0] == '.' || name[n - 4] != '.' ||
        pn_ascii_fold(name[n - 3]) != 't' || pn_ascii_fold(name[n - 2]) != 'n' ||
        pn_ascii_fold(name[n - 1]) != 's')
        return 0;
    path[dir + n] = 0;
    return 1;
}
static int within(uint32_t a, uint32_t bytes) {
    return a >= RAM_BASE && a - RAM_BASE <= RAM_SIZE - bytes;
}
static const volatile uint32_t* physical_table(uint32_t address) {
    /* CP15 and ARM page descriptors return physical addresses. */
    // NOLINTNEXTLINE(performance-no-int-to-ptr)
    return (const volatile uint32_t*)(uintptr_t)address;
}
static int section(const volatile uint32_t* l1, uint32_t ptr) {
    return (l1[ptr >> 20] & 0xfff00003u) == ((ptr & 0xfff00000u) | 2u);
}
/* Same ARM926 direct-map contract as the CM loader. Walk sections in one
 * step. At the end of RAM a coarse table can split the stock heap into
 * 4 KiB pages. Check the physical address of each affected page there. */
static int contiguous(uint32_t begin, uint32_t bytes) {
    if (!within(begin, bytes))
        return 0;
    uint32_t control, table, mode;
    __asm__ volatile("mrs %0,cpsr" : "=r"(mode));
    if ((mode & 31u) == 16u)
        return 0; /* A user-mode task cannot inspect its active page table. */
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(control));
    if (!(control & 1u))
        return 1;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(table));
    table &= 0xffffc000u;
    if (!within(table, 16384))
        return 0;
    const volatile uint32_t* l1 = physical_table(table);
    if (!section(l1, table))
        return 0;
    for (uint32_t p = begin; p < begin + bytes;) {
        if (section(l1, p)) {
            p = (p & 0xfff00000u) + 0x100000u;
            continue;
        }
        uint32_t d = l1[p >> 20], coarse = d & 0xfffffc00u;
        if ((d & 3u) != 1u || !within(coarse, 1024) || !section(l1, coarse))
            return 0;
        const volatile uint32_t* l2 = physical_table(coarse);
        if ((l2[(p >> 12) & 255u] & 0xfffff003u) != (p | 2u))
            return 0;
        p += PAGE;
    }
    return 1;
}
void cx_stage_release(struct cx_stage* stage) {
    if (!stage)
        return;
    if (stage->allocation)
        stage_free(stage->allocation);
    stage->allocation = 0;
    stage->data = 0;
    stage->size = 0;
}
int cx_stage_reserve(struct cx_stage* s, uint32_t reserve) {
    if (!s || s->allocation)
        return CX_STAGE_IN_USE;
    if (!reserve || reserve > MAX_FILE)
        return CX_STAGE_LENGTH;
    s->allocation = stage_alloc(reserve + PAGE - 1);
    if (!s->allocation) {
        cx_stage_release(s);
        return CX_STAGE_ALLOC;
    }
    uint32_t a = (uint32_t)(uintptr_t)s->allocation;
    if (!within(a, reserve + PAGE - 1)) {
        cx_stage_release(s);
        return CX_STAGE_MAPPING;
    }
    uint32_t aligned = (a + PAGE - 1u) & ~(PAGE - 1u);
    if (!contiguous(aligned, reserve)) {
        cx_stage_release(s);
        return CX_STAGE_MAPPING;
    }
    s->data = (uint8_t*)s->allocation + (aligned - a);
    s->size = reserve;
    return 0;
}
static int load(struct cx_stage* s, const char* launcher, const char* name, uint32_t expected,
                uint32_t reserve) {
    if (!s || s->allocation)
        return CX_STAGE_IN_USE;
    char path[256];
    if (!sibling(path, launcher, name))
        return CX_STAGE_PATH;
    void* f = open_file(path, "rb");
    if (!f)
        return CX_STAGE_OPEN;
    int rc = CX_STAGE_LENGTH;
    long end;
    if (seek_file(f, 0, 2) || (end = tell_file(f)) <= 0 || end > MAX_FILE ||
        (expected && (uint32_t)end != expected) ||
        (reserve && ((uint32_t)end > reserve || reserve > MAX_FILE)) || seek_file(f, 0, 0))
        goto close;
    uint32_t bytes = (uint32_t)end;
    if (!reserve)
        reserve = bytes;
    rc = cx_stage_reserve(s, reserve);
    if (rc)
        goto close;
    for (uint32_t offset = 0; offset < bytes;) {
        unsigned n = bytes - offset;
        if (n > (128u << 10))
            n = 128u << 10;
        if (read_file(s->data + offset, 1, n, f) != n) {
            rc = CX_STAGE_READ;
            goto close;
        }
        offset += n;
    }
    s->size = bytes;
    rc = 0;
close:
    if (close_file(f) && !rc)
        rc = CX_STAGE_CLOSE;
    if (rc)
        cx_stage_release(s);
    return rc;
}
int cx_stage_load(struct cx_stage* s, const char* launcher, const char* name, uint32_t expected) {
    return load(s, launcher, name, expected, 0);
}
int cx_stage_probe(struct cx_stage* s, const char* launcher, const char* name, uint32_t reserve) {
    return load(s, launcher, name, 0, reserve);
}
