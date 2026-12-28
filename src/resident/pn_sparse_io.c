/* SPDX-License-Identifier: MIT
 * Single-owner adapter below PNST. Calls the same marshalled REL functions
 * as the fixed disk. New ranges are zeroed and durable before either copy
 * is published. PNST still owns write ordering and recovery of user data.
 */
#include "../stock_container/pn_sparse.h"
#include "pn_sparse_bind.h"
struct volume {
    unsigned pos, length, physical;
    struct sp_map* map;
    struct sp_map banks[2];
};
#define VOL (*(struct volume**)(uintptr_t)SP_ANCHOR)
#define FIXED ((struct volume*)(uintptr_t)1)
static int transfer(int fd, unsigned pos, void* buf, unsigned n, int write) {
    if (base_seek(fd, (int)pos, 0) != (int)pos)
        return 0;
    return (write ? base_write(fd, buf, n) : base_read(fd, buf, n)) == (int)n;
}
static void clear(void* ptr, unsigned n) {
    uint8_t* p = ptr;
    while (n--)
        *p++ = 0;
}
static int available(unsigned bytes) {
    uint8_t spc = 0;
    uint16_t bps = 0;
    uint32_t free = 0, total = 0;
    if (base_space(0, &spc, &bps, &free, &total) || free > total || !spc || !bps)
        return 0;
    unsigned unit = spc * bps;
    return unit <= 16384 && total <= 131072 && free * unit >= bytes + SP_KEEP;
}
static int barrier(int fd) {
    return !base_flush(fd) && !base_sync(0);
}
static int allocate(int fd, struct volume* v, unsigned k) {
    struct sp_map* m = v->map;
    if (k >= SP_COUNT)
        return 0;
    if (m->slot[k])
        return 1;
    unsigned end = sp_end(m);
    if (m->used >= SP_COUNT || !available(SP_BLOCK))
        return 0;
    struct sp_map* zero = &v->banks[m == v->banks];
    clear(zero, SP_TABLE);
    for (unsigned off = 0; off < SP_BLOCK; off += SP_TABLE)
        if (!transfer(fd, end + off, zero, SP_TABLE, 1))
            return 0;
    if (!barrier(fd))
        return 0;
    m->slot[k] = (uint16_t)++m->used;
    m->crc = sp_sum(m);
    unsigned other = m == v->banks;
    for (unsigned i = 0; i < 2; i++)
        if (!transfer(fd, SP_HEAD + (other ^ i) * SP_TABLE, m, SP_TABLE, 1) || !barrier(fd))
            return 0;
    v->physical = end + SP_BLOCK;
    return 1;
}
static int attach(int fd, int size) {
    uint8_t h[64] __attribute__((aligned(4)));
    if (size < SP_HEAD || !transfer(fd, 0, h, sizeof(h), 0))
        return -1;
    if (!sp_header(h)) {
        VOL = FIXED;
        return size;
    }
    unsigned sectors = sp_word(h + 20);
    struct volume* v = base_alloc(sizeof(*v));
    if (!v || !transfer(fd, SP_HEAD, v->banks, 2 * SP_TABLE, 0))
        return -1;
    v->map = sp_choose(v->banks, v->banks + 1, sectors);
    if (!v->map || (unsigned)size - sp_end(v->map) > SP_BLOCK)
        return -1;
    v->physical = (unsigned)size;
    v->pos = 0;
    v->length = (sectors + 11) * SP_SECTOR;
    VOL = v;
    return (int)v->length;
}
int sparse_seek(int fd, int off, unsigned origin) {
    struct volume* v = VOL;
    if (v == FIXED)
        return base_seek(fd, off, origin);
    if (origin == 2 && !off) {
        int size = base_seek(fd, 0, 2);
        if (!v)
            return attach(fd, size);
        return size == (int)v->physical ? (int)v->length : -1;
    }
    if (!v || origin || (unsigned)off > v->length)
        return -1;
    v->pos = (unsigned)off;
    return off;
}
static int access_data(int fd, void* data, unsigned n, int write) {
    struct volume* v = VOL;
    if (v == FIXED)
        return write ? base_write(fd, data, n) : base_read(fd, data, n);
    if (!v || !n || n > 8192 || v->pos > v->length || n > v->length - v->pos)
        return -1;
    unsigned start = v->pos;
    /* Reserve the target before the new journal descriptor can commit.
     * A failed allocation leaves the previous committed descriptor live. */
    if (write && (start == SP_SECTOR || start == 6 * SP_SECTOR)) {
        const uint8_t* h = data;
        if (n != SP_SECTOR)
            return -1;
        unsigned lba = sp_word(h + 32), count = sp_word(h + 36);
        if (!count || count > 4 || lba > v->length / SP_SECTOR - 11 - count)
            return -1;
        for (unsigned i = 0; i < count; i++) {
            unsigned pos = (lba + 11 + i) * SP_SECTOR;
            if (pos >= SP_HEAD && !allocate(fd, v, sp_index(pos)))
                return -1;
        }
    }
    unsigned done = 0;
    while (done < n) {
        unsigned at = start + done, take = sp_span(at, n - done);
        unsigned pos = sp_position(v->map, at);
        uint8_t* p = (uint8_t*)data + done;
        if (pos == ~0u) {
            if (write)
                return -1; /* no allocation after journal commit */
            clear(p, take);
        } else if (!transfer(fd, pos, p, take, write))
            return -1;
        done += take;
    }
    if (!write && !start && n >= 64) {
        if (!sp_header(data))
            return -1;
        sp_mark(data, 0);
    }
    v->pos += n;
    return (int)n;
}
int sparse_read(int fd, void* p, unsigned n) {
    return access_data(fd, p, n, 0);
}
int sparse_write(int fd, const void* p, unsigned n) {
    return access_data(fd, (void*)p, n, 1);
}
