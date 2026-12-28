/* SPDX-License-Identifier: MIT
 * Geometry planner for the project's 2048-byte REL volumes. Move the map banks
 * into new space so every file, directory and inode keeps its original LBA.
 * Both snapshots keep their own map selectors. Input is read-only.
 */
#include "disk_grow.h"
#include <string.h>
#define SECTOR 2048u
#define HEADER 11u
#define PER_MAP 8160u
extern uint32_t pncp_crc32(const void*, uint32_t);
static uint32_t word(const uint8_t* p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void put(uint8_t* p, uint32_t n) {
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(n >> (8 * i));
}
static int equal(const uint8_t* p, const uint8_t* q, unsigned count) {
    while (count--)
        if (*p++ != *q++)
            return 0;
    return 1;
}
static uint32_t checksum(const uint8_t* page, unsigned at) {
    uint32_t sum = word(page + (at == 108 ? 64 : 0));
    for (unsigned i = 0; i < SECTOR; i += 4)
        if (i != at)
            sum += word(page + i);
    return sum;
}
static int change_id(uint8_t* page, unsigned at, const uint8_t* from, const uint8_t* to) {
    uint32_t stored = word(page + at);
    put(page + at, 0);
    if (!equal(page + (at == 52 ? 32 : 48), from, 16) || pncp_crc32(page, SECTOR) != stored)
        return 0;
    memcpy(page + (at == 52 ? 32 : 48), to, 16);
    if (at == 52)
        put(page + 20, word(to + 16));
    put(page + at, pncp_crc32(page, SECTOR));
    return 1;
}
static void mark(uint8_t* bank, unsigned lba, unsigned state) {
    while (lba >= PER_MAP) {
        bank += SECTOR;
        lba -= PER_MAP;
    }
    uint8_t* p = bank + 8 + lba / 4;
    unsigned shift = 2 * (lba & 3);
    *p = (uint8_t)((*p & ~(3u << shift)) | (state << shift));
}
int pn_grow_plan(const struct pn_copy_io* io, uint8_t* scratch, const uint8_t from[32],
                 const uint8_t to[32]) {
    unsigned n = word(from + 16), m = word(to + 16);
    if (!n || n >= m || m > 40960 || n % 8192 || m % 8192)
        return 0;
    /* A resize can only change the final (MiB) byte of a family UUID. */
    if (!equal(from, to, 15) || from[15] != n / 512 || to[15] != m / 512)
        return 0;
    uint8_t *master = scratch + HEADER * SECTOR, *maps = master + SECTOR;
    if (!io->read(io->owner, 0, HEADER + 1, scratch) || word(scratch + 20) != n ||
        !equal(scratch, (const uint8_t*)"PNSTX03", 8) || !change_id(scratch, 52, from, to))
        return 0;
    uint8_t* last = 0;
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* rec = scratch + (1 + 5 * k) * SECTOR;
        unsigned count = word(rec + 36), lba = word(rec + 32);
        if (!equal(rec, (const uint8_t*)"PNSTJR03", 8) || !change_id(rec, 64, from, to) ||
            word(rec + 8) != 1 || word(rec + 20) != 1 || (word(rec + 16) & 1) != k || !count ||
            count > 4 || lba >= n || count > n - lba || word(rec + 40) != count * SECTOR ||
            word(rec + 44) != pncp_crc32(rec + SECTOR, count * SECTOR))
            return 0;
        if (!last || word(rec + 16) > word(last + 16))
            last = rec;
    }
    unsigned x = word(scratch + SECTOR + 16), y = word(scratch + 6 * SECTOR + 16);
    if ((x > y ? x - y : y - x) != 1)
        return 0;
    /* Never silently discard a pending transaction. Remount first. */
    if (!io->read(io->owner, HEADER + word(last + 32), word(last + 36), maps) ||
        !equal(maps, last + SECTOR, word(last + 40)))
        return 0;
    unsigned old = n / 8192 + 1, next = m / 8192 + 1;
    unsigned end0 = word(master + 80), end1 = word(master + 84);
    if (word(master + 64) != 0x5453414d || word(master + 68) != 0x010d047e ||
        word(master + 72) != SECTOR || word(master + 76) != n || word(master + 96) != old ||
        word(master + 108) != checksum(master, 108) || end0 <= old || end0 >= n || end1 >= n ||
        end1 != end0 + old + 1)
        return 0;
    unsigned first = end0 - old;
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* bank = maps + k * (next + 1) * SECTOR;
        if (!io->read(io->owner, HEADER + first + k * (old + 1), old + 1, bank))
            return 0;
        uint8_t* meta = bank + next * SECTOR;
        memcpy(meta, bank + old * SECTOR, SECTOR);
        if (word(meta) != 0x4154454d || word(meta + 16) != first || word(meta + 20) != end0 + 1 ||
            word(meta + 60) != checksum(meta, 60) || word(meta + 24) > n ||
            word(meta + 28) != n - word(meta + 24) || word(meta + 8) >= n || word(meta + 12) >= n)
            return 0;
        for (unsigned j = 0; j < old; j++)
            if (word(bank + j * SECTOR) != 0x50414d49 || ((word(meta + 64) >> (j * 2)) & 3) > 1)
                return 0;
        for (unsigned j = old; j < next; j++) {
            memset(bank + j * SECTOR, 0, SECTOR);
            put(bank + j * SECTOR, 0x50414d49);
        }
        for (unsigned j = first; j <= end1; j++)
            mark(bank, j, 0);
        for (unsigned j = n; j < n + 2 * (next + 1); j++)
            mark(bank, j, 2);
        put(meta + 16, n);
        put(meta + 20, n + next + 1);
        unsigned used = word(meta + 28) + 2 * (next - old);
        put(meta + 24, m - used);
        put(meta + 28, used);
        put(meta + 60, checksum(meta, 60));
        put(master + 80 + 4 * k, n + next + k * (next + 1));
    }
    put(master + 76, m);
    put(master + 96, next);
    put(master + 108, checksum(master, 108));
    /* The first mount replays the newest committed write. If it covered
     * sector zero, replay the relocated master, never the old geometry. */
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* rec = scratch + (1 + 5 * k) * SECTOR;
        if (!word(rec + 32)) {
            memcpy(rec + SECTOR, master, SECTOR);
            put(rec + 44, pncp_crc32(rec + SECTOR, word(rec + 40)));
            put(rec + 64, 0);
            put(rec + 64, pncp_crc32(rec, SECTOR));
        }
    }
    return 1;
}
/* The standalone image tool can still render a new disk from the same plan. */
int pn_grow(const struct pn_copy_io* io, uint8_t* scratch, const uint8_t from[32],
            const uint8_t to[32]) {
    if (!pn_grow_plan(io, scratch, from, to))
        return 0;
    unsigned n = word(from + 16), m = word(to + 16), next = m / 8192 + 1;
    uint8_t* maps = scratch + (HEADER + 1) * SECTOR;
    if (!io->append(io->owner, scratch, HEADER + 1))
        return 0;
    for (unsigned at = 1; at < n;) {
        unsigned count = n - at > 12 ? 12 : n - at;
        if (!io->read(io->owner, HEADER + at, count, scratch) ||
            !io->append(io->owner, scratch, count))
            return 0;
        at += count;
    }
    if (!io->append(io->owner, maps, 2 * (next + 1)))
        return 0;
    memset(scratch, 0, 32 * SECTOR);
    for (unsigned left = m - n - 2 * (next + 1); left;) {
        unsigned count = left > 32 ? 32 : left;
        if (!io->append(io->owner, scratch, count))
            return 0;
        left -= count;
    }
    return 1;
}
