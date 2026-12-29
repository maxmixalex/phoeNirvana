/* SPDX-License-Identifier: MIT
 * Exercise the production PNST journal and the resident adapter on a real
 * manager-created file. Only the private file and allocator calls are mocked.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pnsc_transaction.h"
static struct volume* anchor;
#define SP_ANCHOR (&anchor)
static FILE* disk;
static unsigned remaining, cut, writes, seeks, allocation_seek;
static uint32_t arena[4096];
uint8_t pnr_lower_buffer[PNST_MAX_PAYLOAD_BYTES];
static void* base_alloc(unsigned bytes) {
    assert(bytes <= sizeof(arena));
    return arena;
}
static int base_seek(int fd, int off, unsigned whence) {
    ++seeks;
    return fseek(disk, off, whence) ? -1 : (int)ftell(disk);
}
static int base_read(int fd, void* data, unsigned n) {
    return (int)fread(data, 1, n, disk);
}
static int base_write(int fd, const void* data, unsigned n) {
    long at = ftell(disk);
    if (n == 4096 && at >= 32768) {
        if (at % 65536 == 32768)
            allocation_seek = seeks;
        else
            assert(seeks == allocation_seek);
    }
    if (n == 4096 && ++writes == cut)
        n = 103;
    int rc = (int)fwrite(data, 1, n, disk);
    if (at >= 32768 && at % 65536 == 32768 && n == 4096)
        remaining -= 32;
    return rc;
}
static int base_flush(int fd) {
    return fflush(disk);
}
static int base_sync(void* opaque) {
    return 0;
}
static int base_space(int drive, uint8_t* spc, uint16_t* bps, uint32_t* left, uint32_t* total) {
    *spc = 1;
    *bps = 2048;
    *left = remaining;
    *total = 65536;
    return 0;
}
static struct pn_storage_info space_info;
static uint32_t mapped[40];
#define PN_STORAGE_INFO (&space_info)
#define PN_STORAGE_MAP mapped
#include "../../src/resident/pn_sparse_io.c"
static int rd(void* o, unsigned pos, void* data, unsigned n) {
    return sparse_seek(0, pos, 0) != (int)pos || sparse_read(0, data, n) != (int)n;
}
static int wr(void* o, unsigned pos, const void* data, unsigned n) {
    return sparse_seek(0, pos, 0) != (int)pos || sparse_write(0, data, n) != (int)n;
}
static int sync_file(void* o) {
    return fflush(disk);
}
static int size_file(void* o, unsigned* n) {
    int end = sparse_seek(0, 0, 2);
    *n = end;
    return end < 0;
}
static const struct pnst_io ops = {rd, wr, sync_file, size_file, NULL};
static struct pnst_context tx;
static void mount_disk(const char* path) {
    if (disk)
        assert(!fclose(disk));
    anchor = NULL;
    memset(&tx, 0, sizeof(tx));
    disk = fopen(path, "rb+");
    assert(disk);
    uint8_t h[64];
    assert(fread(h, 1, sizeof(h), disk) == sizeof(h));
    assert(!pnst_open_strict(&tx, &ops, disk, h + 32, sp_word(h + 20)));
}
static void inspect(unsigned lba, unsigned char value) {
    unsigned char data[8192];
    assert(!pnst_read(&tx, lba, data, 4));
    for (unsigned i = 0; i < sizeof(data); i++)
        assert(data[i] == value);
}
int main(int argc, char** argv) {
    assert(argc == 4);
    remaining = 65536;
    mount_disk(argv[1]);
    assert(space_info.host_total_bytes == 128u * 1024 * 1024);
    assert(space_info.host_free_bytes == space_info.host_total_bytes);
    assert(space_info.sparse == (anchor != FIXED));
    assert(space_info.physical_bytes == (unsigned)base_seek(0, 0, 2));
    assert(space_info.write_budget == ~0u);
    if (anchor != FIXED) {
        for (unsigned i = 0; i < SP_COUNT; i++)
            assert(((mapped[i >> 5] >> (i & 31)) & 1) == !!anchor->map->slot[i]);
        remaining = 256;
        assert(!refresh(holes(anchor)));
        assert(!space_info.write_budget && !space_info.extent_budget && space_info.low_space);
        remaining = 1024;
        assert(refresh(holes(anchor)) == 24);
        assert(space_info.extent_budget == 23 && space_info.write_budget == 1024 * 1024);
        remaining = 65537;
        assert(!refresh(holes(anchor)) && !space_info.host_total_bytes);
        assert(!space_info.write_budget && !space_info.extent_budget);
    }
    unsigned lba = tx.sectors - 192;
    unsigned char data[8192];
    memset(data, 0xa5, sizeof(data));
    inspect(lba, 0);
    unsigned before = base_seek(0, 0, 2);
    remaining = atoi(argv[2]);
    cut = atoi(argv[3]);
    int denied = cut || remaining < 320;
    int result = pnst_write_journaled(&tx, tx.last_txid + 1, lba, data, 4);
    assert((result != 0) == denied);
    remaining = 65536;
    cut = 0;
    /* Reboot before home write. No old journal may point into a hole. */
    mount_disk(argv[1]);
    inspect(lba, denied ? 0 : 0xa5);
    memset(data, 0x5b, sizeof(data));
    assert(!pnst_write(&tx, tx.last_txid + 1, lba, data, 4));
    mount_disk(argv[1]);
    inspect(lba, 0x5b);
    /* The write straddles two consecutive extents. */
    unsigned start_seek = seeks;
    assert(!rd(NULL, (lba + 11) * SP_SECTOR, data, sizeof(data)));
    assert(seeks == start_seek + 1);
    for (unsigned i = 0; i < sizeof(data); i++)
        assert(data[i] == 0x5b);
    inspect(lba - 4, 0);
    inspect(lba + 4, 0);
    assert((unsigned)base_seek(0, 0, 2) == before + (anchor == FIXED ? 0 : 2 * SP_BLOCK));
    assert(space_info.physical_bytes == (unsigned)base_seek(0, 0, 2));
    if (anchor != FIXED) {
        unsigned k = (lba - 1) / 32;
        assert(mapped[k >> 5] & (1u << (k & 31)));
        assert(space_info.host_free_bytes == remaining * SP_SECTOR);
    }
    assert(!pnst_close(&tx));
    assert(!fclose(disk));
    return 0;
}
