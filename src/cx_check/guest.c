/* SPDX-License-Identifier: MIT
 * Read-only walk of a newly built CX II non-CAS resource disk. This deliberately
 * reads the factory's inline root and single-level indirect file layout only.
 * No mount, journal replay, FLASH access, or contiguous-file assumption. */
#include <stdint.h>

extern unsigned read_file(void*, unsigned, unsigned, void*);
extern int seek_file(void*, long, int);

struct volume {
    void* file;
    unsigned count;
    uint32_t index[32];
};

static int read_part(struct volume* v, unsigned page, unsigned offset, void* dst, unsigned n) {
    if (page >= v->count || offset >= 2048 || n > 2048 - offset)
        return 0;
    return !seek_file(v->file, (long)((11 + page) * 2048 + offset), 0) &&
           read_file(dst, 1, n, v->file) == n;
}

static int has_name(const uint8_t* item, const char* name) {
    if (item[0] != 0x80 || item[3] != 48 || item[16] != 2 || item[32] != 1)
        return 0;
    unsigned n = 0;
    while (name[n]) {
        unsigned i = 18 + 2 * n + (n >= 7 ? 2 : 0);
        if (n >= 14 || item[i] != (uint8_t)name[n] || item[i + 1])
            return 0;
        n++;
    }
    return item[7] == 2 * n;
}

static int resource(struct volume* v, unsigned id, unsigned log) {
    uint32_t inode[17], indirect[17], first;
    if (id < 5 || id >= 32 || !read_part(v, v->index[id], 0, inode, sizeof inode) ||
        inode[0] != 0x444f4e49 || inode[1] != id || !inode[2] || inode[2] > v->count * 2048 ||
        inode[16] >= 32 || !read_part(v, v->index[inode[16]], 0, indirect, sizeof indirect) ||
        indirect[0] != 0x49444e49 || indirect[1] != inode[16] ||
        !read_part(v, indirect[16], 0, &first, 4))
        return 0;
    return log ? first == 0xffffffff && inode[2] == (2u << 20) : first == 0x04034b50;
}

int cx_guest_files(void* file, unsigned mib) {
    struct volume v;
    v.file = file;
    v.count = mib * 512;
    uint32_t meta, tree;
    uint8_t root[144];
    if (!read_part(&v, 0, 80, &meta, 4) || !read_part(&v, meta, 8, &tree, 4) ||
        !read_part(&v, tree, 64, v.index, sizeof v.index) || v.index[0] != 0x58444e49 ||
        v.index[1] != tree || !read_part(&v, v.index[2], 64, root, sizeof root))
        return -1;
    if (!has_name(root, "phoe-os.tco2") || !has_name(root + 48, "phoe-embed.zip") ||
        !has_name(root + 96, "phoe-log.bin"))
        return -1;
    return resource(&v, root[11], 0) && resource(&v, root[59], 0) && resource(&v, root[107], 1)
               ? 0
               : -1;
}
