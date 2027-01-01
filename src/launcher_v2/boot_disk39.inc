/* SPDX-License-Identifier: MIT
 * Factory for the 2048-byte REL layout. Only the file list and its content
 * come from PNOS. All sectors, volume geometry and references are built here.
 * The launcher stages only changed sectors when replacing system files.
 */
enum { BD_SEC = 2048, BD_HDR = 11, BD_LIMIT = 16, BD_GROUP = 496, BD_META = 128 };
enum { BD_DIR, BD_OUTER, BD_EMBED, BD_LOG, BD_FILE };
struct bd_spec {
    uint32_t kind, bytes, offset, crc;
    uint16_t key, parent;
    char name[16];
};
_Static_assert(sizeof(struct bd_spec) == 36, "PNFILES1 descriptor");
struct bd_inode {
    unsigned number, lba, blocks, groups;
};
struct bd_reference {
    uint32_t at, source, bytes;
};
struct bd_job {
    struct bd_reference refs[128];
    unsigned nrefs, cursor;
    struct pn_disk_progress* ui;
    PN_FILE *input, *output, *source;
    struct bd_update* edit;
    struct bd_sparse* sparse;
    unsigned creating_sparse, pending, source_at;
    struct pn_os_info os;
    struct bd_spec file[BD_LIMIT];
    struct bd_inode node[BD_LIMIT];
    unsigned count, start, sectors, maps, index, used, progress, instance;
    uint8_t temp[65536];
};
#include "disk_sparse.inc"
static unsigned bd_u32(const uint8_t* p) {
    return (unsigned)p[0] | (unsigned)p[1] << 8 | (unsigned)p[2] << 16 | (unsigned)p[3] << 24;
}
static void bd_set(uint8_t* p, unsigned n) {
    for (unsigned i = 0; i < 4; i++)
        p[i] = (uint8_t)(n >> (i * 8));
}
static unsigned bd_sum(const uint8_t* p, unsigned at) {
    unsigned sum = bd_u32(p + (at == 108 ? 64 : 0));
    for (unsigned i = 0; i < BD_SEC; i += 4)
        if (i != at)
            sum += bd_u32(p + i);
    return sum;
}
static unsigned bd_crc(const uint8_t* p, unsigned n) {
    return pncp_crc32_extend(0, p, n);
}
static int bd_slot(const uint8_t* h, int cx) {
    const uint8_t (*ids)[32] = pn_disk_id;
#ifdef PN_UNIFIED
    if (cx)
        ids = pn_cx_disk_id;
#else
    (void)cx;
#endif
    for (unsigned i = 0; i < PN_DISK_COUNT; i++)
        if (equal(h + 32, ids[i], 16) && bd_u32(h + 20) == capacity(i) * 512)
            return (int)i;
    return -1;
}
/* The REL master owns a sector and checks its fixed body. Store the instance
 * in its unused extension, keeping the journal's transport UUID unchanged. */
static int bd_record(const uint8_t* p, struct pn_record* r) {
    const uint8_t* q = p + BD_META;
    if (bd_u32(p + 64) != 0x5453414du || bd_u32(p + 68) != 0x010d047eu ||
        bd_u32(p + 72) != BD_SEC || bd_u32(p + 76) != capacity((int)r->slot) * 512 ||
        bd_u32(p + 108) != bd_sum(p, 108) || !equal(q, (const uint8_t*)"PNVD0001", 8) ||
        bd_u32(q + 16) != bd_crc(q, 16))
        return 0;
    r->os_id = bd_u32(q + 8);
    r->id = bd_u32(q + 12);
    return r->os_id && r->id;
}
static void bd_stamp(uint8_t* p, unsigned os, unsigned id) {
    uint8_t* q = p + BD_META;
    memcpy(q, "PNVD0001", 8);
    bd_set(q + 8, os);
    bd_set(q + 12, id);
    bd_set(q + 16, bd_crc(q, 16));
    /* REL checks only the fixed MAST body. Keep the extension's word sum
     * zero so whole-page checksum tools and the native driver agree. */
    unsigned balance = 0;
    for (unsigned off = 0; off < 24; off += 4)
        balance -= bd_u32(q + off);
    bd_set(q + 24, balance);
    bd_set(p + 108, bd_sum(p, 108));
}
/* A power cut between the two swap renames leaves the old, complete disk
 * under its rollback name. Restore only when no primary exists. */
static int bd_sibling(const char* path, char out[128], const char* leaf) {
    unsigned n = length(path);
    while (n && path[n - 1] != '/')
        n--;
    if (!n || n + length(leaf) >= 128)
        return 0;
    memcpy(out, path, n);
    put(out + n, leaf);
    return 1;
}
static int bd_inspect(const char* path, int cx, struct pn_record* r, int complete, int* missing) {
    PN_FILE* f = current(path, missing);
    if (!f)
        return 0;
    uint8_t* p = pn_malloc(BD_SEC);
    int slot = p && read_all(f, p, BD_SEC) ? bd_slot(p, cx) : -1;
    struct pnst_identity identity;
    r->sparse = slot >= 0 && sp_header(p);
    if (r->sparse)
        sp_mark(p, 0);
    int ok = slot >= 0 && !pnst_validate_header(p, BD_SEC, disk_bytes(slot), 0, 0, &identity);
    if (ok) {
        r->slot = (unsigned)slot;
        ok = !pn_fseek(f, BD_HDR * BD_SEC, 0) && read_all(f, p, BD_SEC) && bd_record(p, r) &&
             (!complete || r->sparse || exact_length(f, disk_bytes(slot)));
        r->physical = disk_bytes(slot);
        if (ok && complete && r->sparse) {
            r->physical = pn_sparse_bytes(f, capacity(slot) * 512);
            ok = r->physical != 0;
        }
    }
    if (p)
        pn_free(p);
    return !pn_fclose(f) && ok;
}
/* A leftover staged copy can be truncated. Only unlink reserved siblings
 * bearing the same CRC-checked instance marker as the live disk. */
static int bd_discard(const char* name, int cx, unsigned id, int complete) {
    struct pn_record temp;
    int missing;
    if (!bd_inspect(name, cx, &temp, complete, &missing))
        return missing;
    return temp.id == id && !pn_unlink(name);
}
#include "boot_update.inc"
static int bd_expand_recover(const char* path, int cx, struct pn_record* r);
static int bd_resume_pack(const char* path, int cx, struct pn_record* r);
static int bd_lookup(const char* path, int cx, struct pn_record* r, int full, int recover) {
    int missing;
    char old[128], tmp[128];
    if (bd_inspect(path, cx, r, full, &missing)) {
        if (!full)
            return 1;
        /* A cut before the first rename leaves a partial. A cut after
         * the second leaves a rollback. Require a complete live file
         * (including EOF/map validation) before removing either sibling. */
        if (bd_sibling(path, tmp, "partial.pnvd.tns"))
            (void)bd_discard(tmp, cx, r->id, 0);
        if (bd_sibling(path, old, "rollback.pnvd.tns"))
            (void)bd_discard(old, cx, r->id, 1);
        return 1;
    }
    if (!missing || !recover)
        return 0;
    if (!bd_sibling(path, tmp, "updating.pnvd.tns"))
        return 0;
    if (!absent(tmp))
        return bd_recover_edit(path, tmp, cx, r);
    if (!bd_sibling(path, tmp, "expanding.pnvd.tns"))
        return 0;
    if (!absent(tmp))
        return bd_expand_recover(path, cx, r);
    if ((bd_sibling(path, tmp, "packing.pnvd.tns") && !absent(tmp)) ||
        (bd_sibling(path, tmp, "trimming.pnvd.tns") && !absent(tmp)))
        return bd_resume_pack(path, cx, r);
    if (!bd_sibling(path, old, "rollback.pnvd.tns") || !bd_inspect(old, cx, r, 1, &missing) ||
        !absent(path) || pn_rename(old, path))
        return 0;
    if (bd_sibling(path, tmp, "partial.pnvd.tns"))
        (void)bd_discard(tmp, cx, r->id, 0);
    return 1;
}
static int pn_record_read(const char* path, int cx, struct pn_record* r) {
    return bd_lookup(path, cx, r, 1, 1);
}
/* The PNOS edition byte is independent of the OEM product number. */
static const char* bd_archive(unsigned edition) {
    switch (edition) {
    case 0x1du:
        return "phoe-os.tco2";
    case 0x1eu:
        return "phoe-os.tcc2";
    case 0x1fu:
        return "phoe-os.tct2";
    default:
        return 0;
    }
}
/* Offsets in the manifest are logical. Every reference points directly to
 * earlier bytes in the on-disk pool. There are no recursive copies, history
 * buffers or extra reads during OS boot. */
static int bd_references(struct bd_job* j, unsigned* limit) {
    uint32_t head[2];
    if (*limit < sizeof(head) || !read_all(j->source, head, sizeof(head)) || !head[0] ||
        head[0] > sizeof(j->refs) / sizeof(j->refs[0]))
        return 0;
    unsigned bytes = head[0] * sizeof(j->refs[0]);
    if (*limit < sizeof(head) + bytes || !read_all(j->source, j->refs, bytes) ||
        bd_crc((uint8_t*)j->refs, bytes) != head[1])
        return 0;
    j->nrefs = head[0];
    j->start += sizeof(head) + bytes;
    unsigned pool = *limit - sizeof(head) - bytes, skipped = 0, end = 0;
    for (unsigned i = 0; i < j->nrefs; ++i) {
        const struct bd_reference* r = j->refs + i;
        if (r->at < end || r->at - skipped > pool || !r->bytes || r->bytes > r->at - skipped ||
            r->source > r->at - skipped - r->bytes || r->bytes > (16u << 20) - pool - skipped)
            return 0;
        end = r->at + r->bytes;
        skipped += r->bytes;
    }
    *limit = pool + skipped;
    return *limit + 16 + j->count * sizeof(struct bd_spec) == j->os.resource_bytes;
}
static int bd_read_resource(struct bd_job* j, uint8_t* out, unsigned n) {
    unsigned skipped = 0, i = 0;
    while (n) {
        while (i < j->nrefs && j->refs[i].at + j->refs[i].bytes <= j->source_at)
            skipped += j->refs[i++].bytes;
        unsigned pos = j->source_at - skipped, chunk = n;
        if (i < j->nrefs) {
            const struct bd_reference* r = j->refs + i;
            unsigned left;
            if (j->source_at < r->at)
                left = r->at - j->source_at;
            else {
                unsigned offset = j->source_at - r->at;
                pos = r->source + offset;
                left = r->bytes - offset;
            }
            if (chunk > left)
                chunk = left;
        }
        if ((pos != j->cursor && pn_fseek(j->source, j->start + pos, 0)) ||
            !read_all(j->source, out, chunk))
            return 0;
        j->cursor = pos + chunk;
        j->source_at += chunk;
        out += chunk;
        n -= chunk;
    }
    return 1;
}
static int bd_manifest(struct bd_job* j) {
    if (!pn_os_probe(j->ui->payload, j->ui, &j->os))
        return 0;
    j->source = pn_fopen(j->ui->payload, "rb");
    uint8_t head[16];
    if (!j->source || j->os.disk_offset > 0x70000000u || j->os.disk_bytes > (32u << 20) ||
        pn_fseek(j->source, j->os.disk_offset, 0) || !read_all(j->source, head, 16) ||
        (!equal(head, (const uint8_t*)"PNFILES1", 8) &&
         !equal(head, (const uint8_t*)"PNFILES2", 8)))
        return 0;
    j->count = bd_u32(head + 8);
    if (j->count < 3 || j->count > BD_LIMIT)
        return 0;
    unsigned n = j->count * sizeof(struct bd_spec);
    if (j->os.disk_bytes < 16 + n || !read_all(j->source, j->file, n) ||
        bd_crc((uint8_t*)j->file, n) != bd_u32(head + 12))
        return 0;
    j->start = j->os.disk_offset + 16 + n;
    unsigned limit = j->os.disk_bytes - 16 - n;
    if (head[7] == '2' && !bd_references(j, &limit))
        return 0;
    unsigned number = 5, lba = j->index + 2;
    for (unsigned i = 0; i < j->count; i++) {
        struct bd_spec* s = j->file + i;
        struct bd_inode* v = j->node + i;
        if (s->kind > BD_FILE ||
            (i < 3 ? s->kind != i + 1u : s->kind != BD_DIR && s->kind != BD_FILE) ||
            (i < 3 && s->parent) || s->parent > i ||
            (s->parent && j->file[s->parent - 1].kind != BD_DIR) || !s->name[0] || s->name[14] ||
            s->name[15] || s->bytes > (16u << 20) || (s->kind == BD_DIR) != (s->bytes == 0) ||
            (s->kind != BD_LOG && (s->offset > limit || s->bytes > limit - s->offset)))
            return 0;
        for (unsigned k = 0; s->name[k]; k++) {
            unsigned c = (unsigned char)s->name[k];
            if (c < 32 || c > 126 || c == '/' || c == '\\' || c == ':' || (!k && c == '.'))
                return 0;
        }
        /* Only the two system-owned paths may be replaced on update.
         * An installation manifest must never redirect replacement into
         * a document, library or log with a matching directory key. */
        if ((!i && !same(s->name, "phoe-os.tcc2") && !same(s->name, "phoe-os.tco2") &&
             !same(s->name, "phoe-os.tct2")) ||
            (i == 1 && !same(s->name, "phoe-embed.zip")))
            return 0;
        v->number = number;
        v->lba = lba;
        v->blocks = (s->bytes + BD_SEC - 1) >> 11;
        v->groups = 0;
        if (v->blocks > BD_GROUP)
            for (unsigned x = 0; x < v->blocks; x += BD_GROUP)
                v->groups++;
        number += 1 + v->groups;
        lba += 1 + v->groups + v->blocks;
    }
    j->used = lba;
    return number <= BD_GROUP && lba + 8 < j->sectors;
}
static int bd_emit(void* owner, const uint8_t* data, uint32_t sectors) {
    struct bd_job* j = owner;
    if (j->edit)
        return bd_put_archive(j, data, sectors);
    unsigned n = sectors * BD_SEC;
    if (pn_fwrite(data, 1, n, j->output) != n || pn_ferror(j->output))
        return 0;
    j->progress += n;
    j->ui->draw(j->ui, 1, j->progress);
    return 1;
}
/* Fresh disks use a single forward stream. Assemble sectors directly in
 * the existing workspace, including file tails and the next file's inode.
 * In-place updates still use the bounded journal staging path. */
static int bd_append(struct bd_job* j, unsigned bytes) {
    j->pending += bytes;
    if (j->pending < sizeof(j->temp))
        return 1;
    if (j->pending != sizeof(j->temp) || !bd_emit(j, j->temp, sizeof(j->temp) / BD_SEC))
        return 0;
    j->pending = 0;
    return 1;
}
/* Log space and fixed-disk padding can span many identical blocks.
 * After the initial partial block, fill the workspace only once. */
static int bd_fill(struct bd_job* j, unsigned byte, unsigned bytes) {
    int filled = 0;
    while (bytes) {
        unsigned room = sizeof(j->temp) - j->pending;
        unsigned n = bytes < room ? bytes : room;
        if (!filled) {
            memset(j->temp + j->pending, byte, n);
            filled = n == sizeof(j->temp);
        }
        if (!bd_append(j, n))
            return 0;
        bytes -= n;
    }
    return 1;
}
static int bd_read(void* owner, uint32_t sector, uint32_t count, uint8_t* data) {
    struct bd_job* j = owner;
    return bd_sparse_fetch(j->sparse, j->input, sector * BD_SEC, data, count * BD_SEC);
}
/* Stream whole sectors. Only the final piece of a file needs padding. */
static int bd_transfer(struct bd_job* j, unsigned remain, unsigned* crc) {
    while (remain) {
        uint8_t* p = j->temp + j->pending;
        unsigned room = j->edit ? CHUNK : sizeof(j->temp) - j->pending;
        unsigned n = remain > room ? room : remain;
        if (!bd_read_resource(j, p, n))
            return 0;
        *crc = pncp_crc32_extend(*crc, p, n);
        unsigned pages = (n + BD_SEC - 1) >> 11;
        if (n < pages * BD_SEC)
            memset(p + n, 0, pages * BD_SEC - n);
        if (!(j->edit ? bd_emit(j, p, pages) : bd_append(j, pages * BD_SEC)))
            return 0;
        remain -= n;
    }
    return 1;
}
static int bd_payload(struct bd_job* j, const struct bd_spec* s) {
    if (s->kind == BD_LOG)
        return bd_fill(j, 255, s->bytes) && bd_fill(j, 0, -s->bytes & (BD_SEC - 1));
    j->source_at = s->offset;
    unsigned crc = 0;
    return bd_transfer(j, s->bytes, &crc) && crc == s->crc;
}
static void bd_inode(uint8_t* p, unsigned number, unsigned size, unsigned flags) {
    memset(p, 0, BD_SEC);
    memcpy(p, "INOD", 4);
    bd_set(p + 4, number);
    bd_set(p + 8, size);
    for (unsigned i = 16; i < 40; i += 8) {
        bd_set(p + i, 0xb4758000u);
        bd_set(p + i + 4, 0x00011ef9u);
    }
    bd_set(p + 40, flags);
}
static void bd_name(uint8_t* q, const struct bd_spec* d, unsigned n) {
    q[1] = (uint8_t)d->key;
    q[2] = (uint8_t)(d->key >> 8);
    q[7] = (uint8_t)(n * 2);
    for (unsigned k = 0; k < n; k++)
        q[18 + 2 * k + (k >= 7 ? 2 : 0)] = (uint8_t)d->name[k];
}
static int bd_directory(struct bd_job* j, unsigned parent) {
    uint8_t* p = j->temp + j->pending;
    bd_inode(p, parent ? j->node[parent - 1].number : 2, 0, parent ? 0x11100 : 0x11040);
    unsigned index = 64;
    for (unsigned i = 0; i < j->count; i++) {
        const struct bd_spec* d = j->file + i;
        if (d->parent != parent)
            continue;
        unsigned n = length(d->name), size = n > 7 ? 48 : 32;
        uint8_t* q = p + index;
        q[0] = 128;
        bd_name(q, d, n);
        q[3] = (uint8_t)size;
        q[9] = d->kind == BD_DIR ? 3 : 1;
        bd_set(q + 11, j->node[i].number);
        q[16] = size == 48 ? 2 : 1;
        if (size == 48)
            q[32] = 1;
        index += size;
    }
    bd_set(p + 8, index - 64);
    return bd_append(j, BD_SEC);
}
static int bd_regular(struct bd_job* j, unsigned i) {
    uint8_t* p = j->temp + j->pending;
    const struct bd_inode* v = j->node + i;
    bd_inode(p, v->number, j->file[i].bytes, v->groups ? 0x10102u : 0x10101u);
    memset(p + 64, 255, BD_SEC - 64);
    unsigned ptr = v->lba + 1;
    if (v->groups) {
        for (unsigned k = 0; k < v->groups; k++)
            bd_set(p + 64 + 4 * k, v->number + 1 + k);
    } else {
        for (unsigned k = 0; k < v->blocks; k++)
            bd_set(p + 64 + 4 * k, ptr + k);
    }
    if (!bd_append(j, BD_SEC))
        return 0;
    unsigned left = v->blocks;
    ptr += v->groups;
    for (unsigned k = 0; k < v->groups; k++) {
        p = j->temp + j->pending;
        memset(p, 0, 64);
        memcpy(p, "INDI", 4);
        bd_set(p + 4, v->number + k + 1);
        memset(p + 64, 255, BD_SEC - 64);
        for (unsigned m = 0; m < BD_GROUP && left; m++, left--)
            bd_set(p + 64 + 4 * m, ptr++);
        if (!bd_append(j, BD_SEC))
            return 0;
    }
    return bd_payload(j, j->file + i);
}
static int bd_header(struct bd_job* j, const uint8_t* uuid) {
    uint8_t* p = j->temp + j->pending;
    memset(p, 0, 12 * BD_SEC);
    memcpy(p, "PNSTX03", 8);
    bd_set(p + 8, 3);
    bd_set(p + 12, BD_SEC);
    bd_set(p + 16, BD_SEC);
    bd_set(p + 20, j->sectors);
    bd_set(p + 24, 4);
    bd_set(p + 28, BD_HDR * BD_SEC);
    memcpy(p + 32, uuid, 16);
    bd_set(p + 48, 1);
    bd_set(p + 52, bd_crc(p, BD_SEC));
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* q = p + (1 + 5 * k) * BD_SEC;
        unsigned gen = (j->sectors >> 2) + k;
        memcpy(q, "PNSTJR03", 8);
        bd_set(q + 8, 1);
        bd_set(q + 12, BD_SEC);
        bd_set(q + 16, gen);
        bd_set(q + 20, 1);
        bd_set(q + 24, gen);
        bd_set(q + 32, j->sectors - 8 + k * 4);
        bd_set(q + 36, 4);
        bd_set(q + 40, 4 * BD_SEC);
        bd_set(q + 44, bd_crc(q + BD_SEC, 4 * BD_SEC));
        memcpy(q + 48, uuid, 16);
        bd_set(q + 64, bd_crc(q, BD_SEC));
    }
    uint8_t* m = p + BD_HDR * BD_SEC;
    memcpy(m + 64, "MAST", 4);
    bd_set(m + 68, 0x010d047e);
    bd_set(m + 72, BD_SEC);
    bd_set(m + 76, j->sectors);
    bd_set(m + 80, 1 + j->maps);
    bd_set(m + 84, 2 + j->maps * 2);
    bd_set(m + 88, 0xb4758000u);
    bd_set(m + 92, 0x11ef9);
    bd_set(m + 96, j->maps);

    bd_set(m + BD_META + 20, 0);
    bd_stamp(m, j->os.os_id, j->instance);
    if (j->creating_sparse) {
        sp_mark(p, 1);
        if (!bd_sparse_map(j))
            return 0;
    }
    if (!bd_append(j, j->creating_sparse ? SP_DATA : SP_HEAD))
        return 0;
    for (unsigned bank = 0; bank < 2; bank++) {
        unsigned selectors = 0;
        for (unsigned z = 0; z < j->maps; z++) {
            p = j->temp + j->pending;
            memset(p, 0, BD_SEC);
            memcpy(p, "IMAP", 4);
            for (unsigned t = 0; t < 8160 && z * 8160 + t < j->used; t++)
                p[8 + (t >> 2)] |= (uint8_t)(2u << ((t & 3u) * 2));
            selectors |= bank << (z * 2);
            if (!bd_append(j, BD_SEC))
                return 0;
        }
        p = j->temp + j->pending;
        memset(p, 0, BD_SEC);
        memcpy(p, "META", 4);
        bd_set(p + 4, 2 + bank);
        bd_set(p + 8, j->index);
        bd_set(p + 12, j->used);
        bd_set(p + 16, 1);
        bd_set(p + 20, 2 + j->maps);
        bd_set(p + 24, j->sectors - j->used);
        bd_set(p + 28, j->used);
        bd_set(p + 36, 4);
        bd_set(p + 64, selectors);
        bd_set(p + 60, bd_sum(p, 60));
        if (!bd_append(j, BD_SEC))
            return 0;
    }
    const struct bd_inode* end = j->node + j->count - 1;
    p = j->temp + j->pending;
    bd_inode(p, 1, 4 * (end->number + 1 + end->groups), 0x10140u);
    memcpy(p + 64, "INDX", 4);
    bd_set(p + 68, j->index);
    bd_set(p + 72, j->index + 1);
    for (unsigned k = 0; k < j->count; k++) {
        const struct bd_inode* v = j->node + k;
        for (unsigned t = 0; t <= v->groups; t++)
            bd_set(p + 64 + 4 * (v->number + t), v->lba + t);
    }
    return bd_append(j, BD_SEC) && bd_directory(j, 0);
}
static int bd_format(struct bd_job* j, int slot) {
    if (!bd_header(j, FAMILY(j->ui, disk_id)[slot]))
        return 0;
    for (unsigned k = 0; k < j->count; k++)
        if (!(j->file[k].kind == BD_DIR ? bd_directory(j, k + 1) : bd_regular(j, k)))
            return 0;
    unsigned at = j->progress + j->pending;
    unsigned tables = j->creating_sparse ? 2 * SP_TABLE : 0;
    if (at != (j->used + BD_HDR) * BD_SEC + tables || at > j->ui->total_bytes)
        return 0;
    if (!bd_fill(j, 0, j->ui->total_bytes - at))
        return 0;
    if (j->pending && !bd_emit(j, j->temp, j->pending / BD_SEC))
        return 0;
    if (j->progress != j->ui->total_bytes)
        return 0;
    j->progress = (BD_HDR + j->sectors) * BD_SEC;
    return 1;
}
static int bd_copy_to(struct bd_job* j, unsigned end) {
    if (j->edit) {
        j->edit->next = end;
        return end <= j->sectors + BD_HDR;
    }
    unsigned at = j->progress / BD_SEC;
    if (at == end)
        return 1;
    if (end < at || end > j->sectors + BD_HDR || pn_fseek(j->input, at * BD_SEC, 0))
        return 0;
    while (at < end) {
        unsigned n = end - at;
        if (n > CHUNK / BD_SEC)
            n = CHUNK / BD_SEC;
        if (!read_all(j->input, j->temp, n * BD_SEC) || !bd_emit(j, j->temp, n))
            return 0;
        at += n;
    }
    return 1;
}
/* Replace only the two system archives. Preserve user inode numbers, logs
 * and document/library contents. Read each IMAP from the selected bank. */
struct bd_install {
    struct bd_job* j;
    uint8_t *meta, *maps, *index, *inode, *indirect, *entries;
    unsigned capacity, external, extra;
    unsigned map_at[2], index_at, ids[2], free, used, next, gen;
    unsigned rename_lba, rename_at;
};
static int bd_write(struct bd_job* j, unsigned lba, unsigned n, const uint8_t* p) {
    if (!lba || lba >= j->sectors || n > j->sectors - lba)
        return 0;
    /* Any newly external index pages must have backing before commit.
     * Replay itself must work without allocating additional storage. */
    if (j->sparse) {
        for (unsigned i = 0; i < n; i++) {
            unsigned k = (lba + i - 1) / 32;
            if (!j->sparse->active->slot[k] &&
                (pnnest_disk_space31(j->edit->host, SP_BLOCK + SP_KEEP) ||
                 !bd_sparse_reserve(j->sparse, &j->input, j->ui->live, k)))
                return 0;
        }
    }
    return bd_log_extent(j, lba + BD_HDR, n, p);
}
static int bd_fetch(struct bd_job* j, unsigned lba, uint8_t* p) {
    return lba && lba < j->sectors && bd_read(j, BD_HDR + lba, 1, p);
}
/* Claim/release only sectors in the expected state. The master, map banks,
 * current directory tree and static headers must never become candidates. */
static int bd_mark(struct bd_install* u, unsigned lba, int claim) {
    if (!lba || lba >= u->j->sectors || lba == u->index_at ||
        (lba >= u->map_at[0] && lba <= u->map_at[1] + u->j->maps))
        return 0;
    unsigned x = lba, z = 0;
    while (x >= 8160) {
        x -= 8160;
        z++;
    }
    uint8_t* b = u->maps + z * BD_SEC + 8 + (x >> 2);
    unsigned shift = (x & 3) * 2, was = (*b >> shift) & 3;
    if (was != (claim ? 0u : 2u) || !(claim ? u->free : u->used))
        return 0;
    if (claim) {
        *b |= (uint8_t)(2u << shift);
        u->used++;
        u->free--;
    } else {
        u->j->edit->released[lba >> 3] |= (uint8_t)(1u << (lba & 7));
        *b &= (uint8_t)~(3u << shift);
        u->used--;
        u->free++;
    }
    return 1;
}
static unsigned bd_claim(struct bd_install* u) {
    struct bd_update* e = u->j->edit;
    for (;;) {
        while (u->next < u->j->sectors) {
            unsigned n = u->next++;
            /* Prefer already backed free space, then old archive pages
             * protected by redo. Only grow if neither has room. */
            unsigned pass = (unsigned)bd_was_used(e, n);
            if (u->j->sparse && !u->j->sparse->active->slot[(n - 1) / 32])
                pass = 2;
            if (pass == e->spill && bd_mark(u, n, 1))
                return n;
        }
        if (e->spill == (u->j->sparse ? 2u : 1u))
            return 0;
        e->spill++;
        u->next = 1;
    }
}
static unsigned bd_entry(struct bd_install* u, unsigned id) {
    if (id >= u->capacity || id * 4 >= bd_u32(u->index + 8))
        return 0;
    return bd_u32(u->entries + 4 * id);
}
static int bd_named(const uint8_t* q, const char* name) {
    unsigned n = length(name);
    if (q[7] != n * 2)
        return 0;
    for (unsigned k = 0; k < n; k++) {
        const uint8_t* c = q + 18 + k * 2 + (k >= 7 ? 2 : 0);
        if (c[0] != (uint8_t)name[k] || c[1])
            return 0;
    }
    return 1;
}
static int bd_load_banks(struct bd_install* u) {
    struct bd_job* j = u->j;
    /* Keep the replacement journal/master until the space check has
     * succeeded. The 13th scratch sector is no longer in use. */
    uint8_t* scratch = j->temp + (BD_HDR + 1) * BD_SEC;
    uint8_t* p = scratch;
    if (!bd_read(j, BD_HDR, 1, p) || bd_u32(p + 96) != j->maps)
        return 0;
    u->map_at[0] = bd_u32(p + 80) - j->maps;
    u->map_at[1] = bd_u32(p + 84) - j->maps;
    if (!u->map_at[0] || u->map_at[0] >= j->sectors || u->map_at[1] != u->map_at[0] + j->maps + 1 ||
        u->map_at[1] + j->maps >= j->sectors)
        return 0;
    for (unsigned k = 0; k < 2; k++) {
        if (!bd_fetch(j, u->map_at[k] + j->maps, p) || bd_u32(p) != 0x4154454du ||
            bd_u32(p + 60) != bd_sum(p, 60) || bd_u32(p + 16) != u->map_at[0] ||
            bd_u32(p + 20) != u->map_at[1])
            return 0;
        if (!k || bd_u32(p + 4) > u->gen) {
            memcpy(u->meta, p, BD_SEC);
            u->gen = bd_u32(p + 4);
        }
    }
    u->index_at = bd_u32(u->meta + 8);
    u->free = bd_u32(u->meta + 24);
    u->used = bd_u32(u->meta + 28);
    u->next = 1;
    if (u->free > j->sectors || u->used != j->sectors - u->free || u->gen > 0xfffffffb)
        return 0;
    /* Before placing bytes in unused sectors, reconcile the selected
     * bitmaps with the free-space counter covered by the META checksum. */
    unsigned unused = 0;
    for (unsigned k = 0; k < j->maps; k++) {
        unsigned b = (bd_u32(u->meta + 64) >> (k * 2)) & 3;
        uint8_t* map = u->maps + k * BD_SEC;
        if (b > 1 || !bd_fetch(j, u->map_at[b] + k, map) || bd_u32(map) != 0x50414d49u)
            return 0;
        for (unsigned i = 0; i < 8160 && k * 8160 + i < j->sectors; i++)
            if (!(map[8 + (i >> 2)] & (3u << (2 * (i & 3)))))
                unused++;
    }
    return unused == u->free;
}
static int bd_load_maps(struct bd_install* u) {
    if (!bd_load_banks(u))
        return 0;
    struct bd_job* j = u->j;
    uint8_t* scratch = j->temp + (BD_HDR + 1) * BD_SEC;
    uint8_t* p = scratch;
    /* The archive extension belongs to the guest edition, not the host.
     * The factory names have exactly the same on-disk record length. */
    unsigned edition = j->edit->record->os_id >> 24;
    const char* prior = 0;
    if (edition != j->os.os_id >> 24) {
        prior = bd_archive(edition);
        if (!prior || same(prior, j->file[0].name))
            return 0;
    }
    if (!bd_fetch(j, u->index_at, u->index) || bd_u32(u->index) != 0x444f4e49u ||
        bd_u32(u->index + 4) != 1 || bd_u32(u->index + 12))
        return 0;
    /* REL moves INDX out of its inode when the 497th key is appended.
     * Load that compact pointer array only, never the documents it indexes. */
    unsigned bytes = bd_u32(u->index + 8), flags = bd_u32(u->index + 40);
    if (bytes < 20 || bytes > j->sectors * 4 || (bytes & 3))
        return 0;
    unsigned reserve = (bytes + 2 * 17 * 4 + BD_SEC - 1) >> 11;
    u->capacity = reserve * (BD_SEC / 4);
    /* Two output inodes stay live until the sequential pass finishes. */
    unsigned available = sizeof(j->temp) - (unsigned)(u->indirect + BD_SEC - j->temp);
    u->extra = reserve * BD_SEC > available;
    u->entries = u->extra ? pn_malloc(reserve * BD_SEC) : u->indirect + BD_SEC;
    if (!u->entries)
        return 0;
    memset(u->entries, 0, reserve * BD_SEC);
    if (flags == 0x10140u && bytes <= BD_GROUP * 4)
        memcpy(u->entries, u->index + 64, bytes);
    else if (flags == 0x10141u) {
        u->external = (bytes + BD_SEC - 1) >> 11;
        for (unsigned k = 0; k < u->external; k++)
            if (!bd_fetch(j, bd_u32(u->index + 64 + 4 * k), u->entries + BD_SEC * k))
                return 0;
    } else
        return 0;
    if (bd_u32(u->entries) != 0x58444e49u)
        return 0;
    unsigned root = bd_entry(u, 2);
    if (!bd_fetch(j, root, p) || bd_u32(p) != 0x444f4e49u || bd_u32(p + 4) != 2)
        return 0;
    unsigned dirbytes = bd_u32(p + 8);
    if (bd_u32(p + 40) == 0x11041u) {
        /* The two factory entries always precede user-added root files. */
        root = bd_u32(p + 64);
        if (!bd_fetch(j, root, p))
            return 0;
        if (dirbytes > BD_SEC)
            dirbytes = BD_SEC;
    } else if (bd_u32(p + 40) == 0x11040u && dirbytes <= BD_SEC - 64)
        p += 64;
    else
        return 0;
    for (unsigned at = 0; at + 48 <= dirbytes; at += 16) {
        const uint8_t* q = p + at;
        if (q[0] != 128 || q[3] != 48 || q[9] != 1)
            continue;
        for (unsigned i = 0; i < 2; i++) {
            const struct bd_spec* spec = j->file + i;
            if (!i && prior) {
                if (bd_named(q, spec->name))
                    return 0;
                if (!bd_named(q, prior))
                    continue;
                u->rename_lba = root;
                u->rename_at = (unsigned)(q - scratch);
            } else if ((q[1] | (unsigned)q[2] << 8) != spec->key || !bd_named(q, spec->name))
                continue;
            if (u->ids[i])
                return 0;
            u->ids[i] = bd_u32(q + 11);
        }
    }
    return u->ids[0] >= 5 && u->ids[1] >= 5 && u->ids[0] != u->ids[1];
}
static int bd_free_resource(struct bd_install* u, unsigned i) {
    unsigned id = u->ids[i];
    uint8_t *p = u->inode + i * BD_SEC, *q = u->indirect;
    if (!bd_fetch(u->j, bd_entry(u, id), p) || bd_u32(p) != 0x444f4e49u || bd_u32(p + 4) != id ||
        !bd_u32(p + 8) || bd_u32(p + 8) > (16u << 20) || bd_u32(p + 12))
        return 0;
    unsigned left = (bd_u32(p + 8) + BD_SEC - 1) >> 11;
    unsigned flags = bd_u32(p + 40);
    if (flags != 0x10102u && (flags != 0x10101u || left > BD_GROUP))
        return 0;
    for (unsigned g = 0; left; g++) {
        uint8_t* pointers = p;
        if (flags == 0x10102u) {
            unsigned indirect = bd_u32(p + 64 + g * 4), lba = bd_entry(u, indirect);
            if (indirect < 5 || !bd_fetch(u->j, lba, q) || bd_u32(q) != 0x49444e49u ||
                bd_u32(q + 4) != indirect || !bd_mark(u, lba, 0))
                return 0;
            bd_set(u->entries + indirect * 4, 0);
            pointers = q;
        }
        for (unsigned k = 0; k < BD_GROUP && left; k++, left--)
            if (!bd_mark(u, bd_u32(pointers + 64 + 4 * k), 0))
                return 0;
    }
    return 1;
}
/* Claim free sectors in ascending order, then spill into released sectors
 * via the redo stream. Never copy the gaps between file extents. */
static int bd_install_resource(struct bd_install* u, unsigned i) {
    struct bd_job* j = u->j;
    const struct bd_spec* spec = j->file + i;
    const struct bd_inode* layout = j->node + i;
    uint8_t* inode = u->inode + i * BD_SEC;
    unsigned blocks = layout->blocks, left = spec->bytes, crc = 0;
    j->source_at = spec->offset;
    memset(inode + 64, 255, BD_SEC - 64);
    bd_set(inode + 8, left);
    bd_set(inode + 40, layout->groups ? 0x10102u : 0x10101u);
    for (unsigned group = 0; blocks; group++) {
        unsigned at = 0;
        uint8_t* pointers = inode;
        if (layout->groups) {
            unsigned num = 5;
            while (num < u->capacity && bd_entry(u, num))
                num++;
            if (num == u->capacity)
                return 0;
            if ((num + 1) * 4 > bd_u32(u->index + 8))
                bd_set(u->index + 8, (num + 1) * 4);
            at = bd_claim(u);
            if (!at)
                return 0;
            bd_set(u->entries + num * 4, at);
            bd_set(inode + 64 + group * 4, num);
            pointers = u->indirect;
            memset(pointers, 0, 64);
            memcpy(pointers, "INDI", 4);
            bd_set(pointers + 4, num);
            memset(pointers + 64, 255, BD_SEC - 64);
        }
        unsigned count = blocks > BD_GROUP ? BD_GROUP : blocks;
        for (unsigned k = 0; k < count; k++) {
            unsigned one = bd_claim(u);
            if (!one)
                return 0;
            bd_set(pointers + 64 + k * 4, one);
        }
        if (at && (!bd_copy_to(j, BD_HDR + at) || !bd_emit(j, pointers, 1)))
            return 0;
        for (unsigned k = 0; k < count;) {
            unsigned start = bd_u32(pointers + 64 + k * 4), run = 1;
            while (k + run < count && bd_u32(pointers + 64 + (k + run) * 4) == start + run)
                run++;
            unsigned n = run * BD_SEC;
            if (n > left)
                n = left;
            if (!bd_copy_to(j, BD_HDR + start) || !bd_transfer(j, n, &crc))
                return 0;
            left -= n;
            k += run;
        }
        blocks -= count;
    }
    return !left && crc == spec->crc;
}
static int bd_rebuild(struct bd_install* u) {
    struct bd_job* j = u->j;
    if (!bd_load_maps(u))
        return 0;
    /* Worst case: every excess payload page is its own record. Account for
     * two map banks, both journal slots, the index and an edition rename. */
    unsigned need = j->edit->total;
    unsigned pages = BD_HDR + 2 * (j->maps + 1) + 4 + u->capacity / (BD_SEC / 4);
    pages += 4; /* possible home sectors of a still-live journal */
    unsigned free_before = u->free;
    for (unsigned i = 0; i < 2; i++)
        if (!bd_free_resource(u, i))
            return 0;
    if (j->sparse) {
        unsigned released = u->free - free_before;
        pages += need < released ? need : released;
    } else if (need > free_before)
        pages += need - free_before;
    if (u->free < need || !bd_redo_start(j, pages) ||
        !bd_log_extent(j, 1, BD_HDR, j->temp + BD_SEC))
        return 0;
    for (unsigned i = 0; i < 2; i++)
        if (!bd_install_resource(u, i))
            return 0;
    if (j->edit->total != j->edit->done)
        return 0;
    if (u->rename_lba) {
        if (!bd_fetch(j, u->rename_lba, j->temp))
            return 0;
        bd_name(j->temp + u->rename_at, j->file, length(j->file[0].name));
        if (!bd_write(j, u->rename_lba, 1, j->temp))
            return 0;
    }
    for (unsigned i = 0; i < 2; i++)
        if (!bd_write(j, bd_entry(u, u->ids[i]), 1, u->inode + i * BD_SEC))
            return 0;
    unsigned bytes = bd_u32(u->index + 8);
    if (u->external || bytes > BD_GROUP * 4) {
        if (!u->external) {
            bd_set(u->index + 40, 0x10141u);
            memset(u->index + 64, 255, BD_SEC - 64);
        }
        for (unsigned k = 0; k < (bytes + BD_SEC - 1) >> 11; k++) {
            if (k >= u->external) {
                unsigned at = bd_claim(u);
                if (!at)
                    return 0;
                bd_set(u->index + 64 + 4 * k, at);
            }
            if (!bd_write(j, bd_u32(u->index + 64 + 4 * k), 1, u->entries + BD_SEC * k))
                return 0;
        }
    } else
        memcpy(u->index + 64, u->entries, bytes);
    if (!bd_write(j, u->index_at, 1, u->index))
        return 0;
    bd_set(u->meta + 24, u->free);
    bd_set(u->meta + 28, u->used);
    for (unsigned bank = 0; bank < 2; bank++) {
        unsigned selectors = 0;
        for (unsigned k = 0; k < j->maps; k++)
            selectors |= bank << (2 * k);
        bd_set(u->meta + 64, selectors);
        bd_set(u->meta + 4, (u->gen | 1u) + 1 + bank);
        bd_set(u->meta + 60, bd_sum(u->meta, 60));
        if (!bd_write(j, u->map_at[bank], j->maps, u->maps) ||
            !bd_write(j, u->map_at[bank] + j->maps, 1, u->meta))
            return 0;
    }
    return 1;
}
static int bd_upgrade_maps(struct bd_job* j) {
    struct bd_install u = {0};
    u.j = j;
    u.maps = j->temp + CHUNK;
    u.meta = u.maps + 6 * BD_SEC;
    u.index = u.meta + BD_SEC;
    u.inode = u.index + BD_SEC;
    u.indirect = u.inode + 2 * BD_SEC;
    int ok = bd_rebuild(&u);
    if (u.extra && u.entries)
        pn_free(u.entries);
    return ok;
}
static int bd_clean_prefix(struct bd_job* j, const struct pn_record* r) {
    uint8_t* p = j->temp;
    if (!bd_read(j, 0, 12, p))
        return 0;
    uint8_t* master = p + BD_HDR * BD_SEC;

    struct pn_record check;
    check.slot = r->slot;
    if (!bd_record(master, &check) || check.id != r->id || check.os_id != r->os_id)
        return 0;
    /* Refuse to lose a newer write that still awaits journal replay. */
    uint8_t* latest =
        bd_u32(p + BD_SEC + 16) > bd_u32(p + 6 * BD_SEC + 16) ? p + BD_SEC : p + 6 * BD_SEC;
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* q = p + (1 + 5 * k) * BD_SEC;
        unsigned n = bd_u32(q + 36), lba = bd_u32(q + 32);
        if (!n || n > 4 || lba > j->sectors - n || !equal(q, (const uint8_t*)"PNSTJR03", 8))
            return 0;
        unsigned prior = bd_u32(q + 64);
        bd_set(q + 64, 0);
        if (bd_crc(q, BD_SEC) != prior || bd_u32(q + 44) != bd_crc(q + BD_SEC, n * BD_SEC) ||
            !equal(q + 48, p + 32, 16) || bd_u32(q + 40) != n * BD_SEC)
            return 0;
        bd_set(q + 64, prior);
        if (latest == q && (!bd_read(j, BD_HDR + lba, n, p + 12 * BD_SEC) ||
                            !equal(q + BD_SEC, p + 12 * BD_SEC, n * BD_SEC)))
            return 0;
    }
    return 1;
}
static int bd_duplicate(struct bd_job* j, const struct pn_record* r, int upgrade) {
    if (!bd_clean_prefix(j, r))
        return 0;
    uint8_t* p = j->temp;
    uint8_t* master = p + BD_HDR * BD_SEC;
    uint8_t* latest =
        bd_u32(p + BD_SEC + 16) > bd_u32(p + 6 * BD_SEC + 16) ? p + BD_SEC : p + 6 * BD_SEC;
    bd_stamp(master, upgrade ? j->os.os_id : r->os_id, upgrade ? r->id : j->instance);
    /* A committed sector-zero journal copy must replay the *new* identity. */
    for (unsigned k = 0; k < 2; k++) {
        uint8_t* q = p + (1 + 5 * k) * BD_SEC;
        unsigned n = bd_u32(q + 36), lba = bd_u32(q + 32);
        if (upgrade) {
            /* A factory journal can still point at REL-free sectors. Staging
             * archives there would invalidate the pre-commit disk on retry.
             * Route those pages through redo until the journals are replaced. */
            if (q == latest) {
                for (unsigned t = lba; t < lba + n; ++t)
                    j->edit->released[t >> 3] |= (uint8_t)(1u << (t & 7));
            }
            /* Both journal slots now describe a committed master. Replaying
             * stale IMAP/META writes would undo the new allocation snapshot. */
            n = 1;
            bd_set(q + 32, 0);
            bd_set(q + 36, n);
            bd_set(q + 40, n * BD_SEC);
        }
        if (!lba || upgrade) {
            memcpy(q + BD_SEC, master, BD_SEC);
            bd_set(q + 44, bd_crc(q + BD_SEC, n * BD_SEC));
            bd_set(q + 64, 0);
            bd_set(q + 64, bd_crc(q, BD_SEC));
        }
    }
    if (upgrade)
        return bd_upgrade_maps(j) && bd_redo_end(j);
    if (!bd_emit(j, p, 12))
        return 0;
    if (!r->sparse)
        return bd_copy_to(j, BD_HDR + j->sectors);
    if (pn_fseek(j->input, SP_HEAD, 0))
        return 0;
    for (unsigned left = r->physical - SP_HEAD; left;) {
        unsigned n = left > CHUNK ? CHUNK : left;
        if (!read_all(j->input, p, n) || !bd_emit(j, p, n / BD_SEC))
            return 0;
        left -= n;
    }
    j->progress = disk_bytes(r->slot);
    return 1;
}
enum bd_op { BD_NEW, BD_COPY, BD_UPDATE };
static int bd_run(const char* dst, int slot, struct pn_disk_progress* ui, enum bd_op op,
                  unsigned target, const struct pnnest_handoff* host) {
    int update = op == BD_UPDATE;
    struct pn_record r = {0};
    if (op != BD_NEW) {
        if (!pn_record_read(ui->live, ui->cx, &r))
            return 0;
        slot = (int)r.slot;
    }
    char tmp[128], old[128];
    if (slot < 0 || slot >= (int)PN_DISK_COUNT || !bd_sibling(dst, tmp, "partial.pnvd.tns") ||
        !bd_sibling(dst, old, "rollback.pnvd.tns"))
        return 0;
    if (update) {
        if (!bd_discard(tmp, ui->cx, r.id, 0) || !bd_discard(old, ui->cx, r.id, 1) ||
            !bd_sibling(dst, tmp, "update.pnvd.tns") ||
            !bd_sibling(dst, old, "updating.pnvd.tns") || !absent(old))
            return 0;
    } else if (!ui->instance_id || !absent(dst) || !absent(tmp) || !absent(old))
        return 0;
    unsigned bytes = sizeof(struct bd_job) + (update ? sizeof(struct bd_update) : 0);
    struct bd_job* j = pn_malloc(bytes);
    if (!j)
        return 0;
    memset(j, 0, bytes);
    j->ui = ui;
    j->instance = ui->instance_id;
    j->sectors = capacity(slot) * 512;
    j->maps = (j->sectors + 8159) / 8160;
    j->index = 3 + 2 * j->maps;
    if (update) {
        j->edit = (struct bd_update*)(j + 1);
        j->edit->host = host;
        j->edit->record = &r;
        j->edit->file = tmp;
#ifdef PN_UNIFIED
        if (r.os_id != target && pn_check_boot(ui, ui->payload, j->temp)) {
            pn_free(j);
            return -1;
        }
#endif
    }
    j->creating_sparse = op == BD_NEW && ui->sparse;
    int ok = op == BD_COPY || bd_manifest(j);
    int space =
        ok && j->creating_sparse ? pnnest_disk_space31(host, bd_sparse_size(j) + SP_KEEP) : 0;
    if (space)
        ok = 0;
    if (update && j->os.os_id != target)
        ok = 0;
    if (ok && op != BD_NEW) {
        j->input = pn_fopen(ui->live, update ? "r+b" : "rb");
        ok = j->input != 0;
        if (ok && r.sparse) {
            j->sparse = pn_malloc(sizeof(*j->sparse));
            ok = j->sparse && bd_sparse_open(j->input, j->sparse, j->sectors);
        }
    }
    if (ok) {
        ui->buffer = j->temp;
        ui->size = sizeof(j->temp);
        ui->operation = op == BD_COPY        ? PN_CLONE
                        : update             ? PN_INSTALL
                        : j->creating_sparse ? PN_CREATE_SPARSE
                                             : PN_CREATE;
        ui->total_bytes = op == BD_COPY        ? r.physical
                          : j->creating_sparse ? bd_sparse_size(j)
                                               : disk_bytes(slot);
        if (update) {
            j->edit->total =
                j->node[0].blocks + j->node[0].groups + j->node[1].blocks + j->node[1].groups;
            ui->total_bytes = j->edit->total * BD_SEC;
        }
        ui->draw(ui, 0, 0);
        if (!update) {
            j->output = pn_fopen(tmp, "wb");
            ok = j->output != 0;
        }
        if (ok)
            ok = op == BD_NEW ? bd_format(j, slot) : bd_duplicate(j, &r, update);
        if (j->output && pn_fclose(j->output))
            ok = 0;
    }
    if (j->sparse)
        pn_free(j->sparse);
    if (j->source && pn_fclose(j->source))
        ok = 0;
    if (j->input && pn_fclose(j->input))
        ok = 0;
    if (!update && j->progress != disk_bytes(slot))
        ok = 0;
    int result = 0;
    if (ok && update)
        result = bd_publish_edit(dst, tmp, old, &r, 1, j->temp);
    else if (ok && absent(dst) && !pn_rename(tmp, dst))
        result = 1;
    if (!result && j->output)
        pn_unlink(tmp);
    if (ui->buffer == j->temp) {
        if (result == 1)
            ui->draw(ui, 1, ui->total_bytes);
        ui->draw(ui, 3, 0);
        ui->buffer = 0;
        ui->size = 0;
        ui->total_bytes = 0;
    }
    if ((update && j->edit->no_space) || space == PNNEST_NO_SPACE)
        result = -2;
    pn_free(j);
    return result;
}
static int pn_create(const char* dst, int slot, struct pn_disk_progress* ui,
                     const struct pnnest_handoff* host) {
    return bd_run(dst, slot, ui, BD_NEW, 0, host);
}
static int pn_clone(const char* dst, struct pn_disk_progress* ui) {
    return bd_run(dst, 0, ui, BD_COPY, 0, 0);
}
#include "disk_expand.inc"
#include "disk_repack.inc"
static int pn_upgrade(struct pn_disk_progress* ui, unsigned target,
                      const struct pnnest_handoff* host) {
    return bd_run(ui->live, 0, ui, BD_UPDATE, target, host);
}
