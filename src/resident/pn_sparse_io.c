/* SPDX-License-Identifier: MIT
 * Single-owner adapter below PNST. Calls the same marshalled REL functions
 * as the fixed disk. New ranges are zeroed and durable before either copy
 * is published. PNST still owns write ordering and recovery of user data.
 */
#include "../stock_container/pn_sparse.h"
#include "pn_sparse_bind.h"
#include "../stock_container/pn_storage_info.h"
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
/* The guest consumes a snapshot. Only the private owner queries the
 * mounted host volume and approves an actual allocation. */
static unsigned refresh(unsigned holes) {
    volatile struct pn_storage_info* info = PN_STORAGE_INFO;
    uint8_t spc = 0;
    uint16_t bps = 0;
    uint32_t free = 0, total = 0;
    int rc = base_space(0, &spc, &bps, &free, &total);
    unsigned unit = spc * bps;
    if (rc || free > total || !unit || unit > 16384 || !total || total > 131072) {
        info->write_budget = info->extent_budget = 0;
        info->host_total_bytes = info->host_free_bytes = 0;
        info->low_space = 1;
        return 0;
    }
    unsigned left = free * unit;
    /* Leave an extra margin for host metadata, guest file indexes and
     * finishing transfers. Already backed extents are always writable. */
    unsigned available = left > SP_KEEP ? (left - SP_KEEP) / SP_BLOCK : 0;
    unsigned budget = left > 2 * SP_KEEP ? (left - 2 * SP_KEEP) / SP_BLOCK : 0;
    info->extent_budget = available ? available - 1 : 0;
    info->write_budget = budget >= holes ? ~0u : budget * SP_BLOCK;
    info->low_space = holes && !budget;
    info->host_free_bytes = left;
    info->host_total_bytes = total * unit;
    return available;
}
static unsigned holes(const struct volume* v) {
    return (v->length / SP_SECTOR - 11) / 32 - v->map->used;
}
static void mark_block(unsigned k) {
    PN_STORAGE_MAP[k >> 5] |= 1u << (k & 31);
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
    if (m->used >= SP_COUNT || !refresh(holes(v)))
        return 0;
    struct sp_map* zero = &v->banks[m == v->banks];
    clear(zero, SP_TABLE);
    /* A full write advances the private REL descriptor. Do not seek
     * through the growing file again for every 4 KiB in this extent. */
    if (base_seek(fd, (int)end, 0) != (int)end)
        return 0;
    for (unsigned off = 0; off < SP_BLOCK; off += SP_TABLE)
        if (base_write(fd, zero, SP_TABLE) != SP_TABLE)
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
    mark_block(k);
    PN_STORAGE_INFO->physical_bytes = v->physical;
    refresh(holes(v));
    return 1;
}
static int attach(int fd, int size) {
    uint8_t h[64] __attribute__((aligned(4)));
    if (size < SP_HEAD || !transfer(fd, 0, h, sizeof(h), 0))
        return -1;
    if (!sp_header(h)) {
        VOL = FIXED;
        PN_STORAGE_INFO->sparse = 0;
        PN_STORAGE_INFO->physical_bytes = (unsigned)size;
        refresh(0);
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
    for (unsigned i = 0; i < SP_COUNT / 32; i++)
        PN_STORAGE_MAP[i] = 0;
    for (unsigned i = 0; i < SP_COUNT; i++)
        if (v->map->slot[i])
            mark_block(i);
    PN_STORAGE_INFO->sparse = 1;
    PN_STORAGE_INFO->physical_bytes = v->physical;
    refresh(holes(v));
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
        /* An 8 KiB PNST span can cross at most one extent boundary.
         * Keep a single REL transfer when both halves are contiguous. */
        if (take < n - done && pos != ~0u && sp_position(v->map, at + take) == pos + take)
            take = n - done;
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
