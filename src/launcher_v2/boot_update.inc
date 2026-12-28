/* SPDX-License-Identifier: MIT
 * The original REL allocation map stays valid during preparation. Most
 * updates write both archives into unallocated sectors. The redo file only
 * holds the new index, map banks, journals and any data that would occupy
 * old archive sectors on a nearly full volume.
 *
 * disk -> updating is the commit point. Before that rename the old disk
 * remains usable. After it, a reboot finishes the same closed redo stream
 * before making the disk visible again. Never replay beside a live disk.
 */
struct bd_update {
    const struct pnnest_handoff* host;
    const struct pn_record* record;
    const char* file;
    unsigned crc, next, done, total, spill;
    int no_space;
    /* One bit per released sector. Claim old archive space last. */
    uint8_t released[40960 / 8];
};
struct bd_ticket {
    char magic[8];
    uint32_t id, slot, from, to, crc;
};
static int bd_owner(const struct bd_ticket* h, const struct pn_record* r, int discard) {
    return equal((const uint8_t*)h->magic, (const uint8_t*)"PNEDIT01", 8) && h->id &&
           h->id == r->id && (h->slot == r->slot || (discard && h->slot < r->slot)) && h->from &&
           h->to && h->crc == bd_crc((const uint8_t*)h, sizeof(*h) - 4) &&
           (r->os_id == h->from || r->os_id == h->to);
}
/* A pre-commit interruption or a cut after final publish can leave the
 * closed redo next to the original filename. Only replace our own ticket. */
static int bd_redo_start(struct bd_job* j, unsigned pages) {
    const char* file = j->edit->file;
    const struct pn_record* r = j->edit->record;
    int missing;
    PN_FILE* f = current(file, &missing);
    struct bd_ticket h;
    if (f) {
        /* A live disk can grow between an abandoned edit and the next
         * attempt. Never replay a smaller disk's ticket on the larger one. */
        int ok = read_all(f, &h, sizeof(h)) && bd_owner(&h, r, 1);
        if (pn_fclose(f) || !ok || pn_unlink(file))
            return 0;
    } else if (!missing)
        return 0;
    int rc = pnnest_disk_space31(j->edit->host, pages * (BD_SEC + 8u) + 64);
    if (rc) {
        j->edit->no_space = rc == PNNEST_NO_SPACE;
        return 0;
    }
    j->output = pn_fopen(file, "wb");
    memcpy(h.magic, "PNEDIT01", 8);
    h.id = r->id;
    h.slot = r->slot;
    h.from = r->os_id;
    h.to = j->os.os_id;
    h.crc = bd_crc((const uint8_t*)&h, sizeof(h) - 4);
    j->edit->crc = h.crc;
    return j->output && pn_fwrite(&h, 1, sizeof(h), j->output) == sizeof(h) &&
           !pn_ferror(j->output);
}
static int bd_log_extent(struct bd_job* j, unsigned sector, unsigned count, const uint8_t* p) {
    unsigned bytes = count * BD_SEC;
    uint32_t range[2] = {sector, count};
    if (!sector || !count || count > CHUNK / BD_SEC || sector > BD_HDR + j->sectors - count ||
        pn_fwrite(range, 1, sizeof(range), j->output) != sizeof(range) ||
        pn_fwrite(p, 1, bytes, j->output) != bytes || pn_ferror(j->output))
        return 0;
    unsigned crc = pncp_crc32_extend(j->edit->crc, range, sizeof(range));
    j->edit->crc = pncp_crc32_extend(crc, p, bytes);
    return 1;
}
static int bd_redo_end(struct bd_job* j) {
    uint32_t end[2] = {0, j->edit->crc};
    return pn_fwrite(end, 1, sizeof(end), j->output) == sizeof(end) && !pn_ferror(j->output);
}
static int bd_was_used(const struct bd_update* e, unsigned lba) {
    return (e->released[lba >> 3] >> (lba & 7)) & 1;
}
/* The map allocator can switch from unused to reclaimed space in the
 * middle of an indirect group. Never write through to a reclaimed page. */
static int bd_put_archive(struct bd_job* j, const uint8_t* data, unsigned count) {
    struct bd_update* e = j->edit;
    if (e->next <= BD_HDR || !count || count > CHUNK / BD_SEC ||
        e->next > BD_HDR + j->sectors - count)
        return 0;
    while (count) {
        unsigned n = 1, at = e->next - BD_HDR;
        int used = bd_was_used(e, at);
        while (n < count && bd_was_used(e, at + n) == used)
            ++n;
        if (used) {
            if (!bd_log_extent(j, e->next, n, data))
                return 0;
        } else if (!bd_store(&j->input, j->sparse, j->ui->live, e->next * BD_SEC, data, n * BD_SEC,
                             e->host))
            return 0;
        data += n * BD_SEC;
        count -= n;
        e->next += n;
        e->done += n;
    }
    j->ui->draw(j->ui, 1, e->done * BD_SEC);
    return 1;
}
/* The commit stream has no paths, only bounded extents in this record.
 * The first entry replaces both PNST journals and the master. Physical
 * sector zero never changes. Read the whole stream before applying a byte. */
static int bd_walk(PN_FILE* log, PN_FILE* out, struct bd_sparse* sparse, const struct bd_ticket* h,
                   uint8_t* buffer) {
    unsigned crc = h->crc, limit = capacity((int)h->slot) * 512 + BD_HDR, left = limit;
    if (pn_fseek(log, sizeof(*h), 0))
        return 0;
    for (;;) {
        uint32_t range[2];
        if (!read_all(log, range, sizeof(range)))
            return 0;
        unsigned at = range[0], n = range[1], bytes = n * BD_SEC;
        if (!at)
            return left < limit && (out || n == crc) && at_end(log);
        if (!n || n > CHUNK / BD_SEC || n > left || at > limit - n || !read_all(log, buffer, bytes))
            return 0;
        if (left == limit) {
            struct pn_record record = {.slot = h->slot};
            if (at != 1 || n != BD_HDR || !bd_record(buffer + (BD_HDR - 1) * BD_SEC, &record) ||
                record.id != h->id || record.os_id != h->to)
                return 0;
        } else if (at <= BD_HDR)
            return 0;
        left -= n;
        if (!out) {
            crc = pncp_crc32_extend(crc, range, sizeof(range));
            crc = pncp_crc32_extend(crc, buffer, bytes);
        } else if (!bd_store(&out, sparse, 0, at * BD_SEC, buffer, bytes, 0))
            return 0;
    }
}
/* A torn final MAST write can still be identified by the two preceding
 * master copies inside the redo range. Do not guess from the disk size. */
static int bd_recover_owner(const char* path, int cx, struct pn_record* r, uint8_t* data) {
    int missing;
    if (bd_inspect(path, cx, r, 1, &missing))
        return 1;
    PN_FILE* f = pn_fopen(path, "rb");
    if (!f)
        return 0;
    int slot = read_all(f, data, BD_SEC) ? bd_slot(data, cx) : -1;
    struct pnst_identity identity;
    r->sparse = slot >= 0 && sp_header(data);
    if (r->sparse)
        sp_mark(data, 0);
    int ok = slot >= 0 && !pnst_validate_header(data, BD_SEC, disk_bytes(slot), 0, 0, &identity) &&
             (r->sparse ? pn_sparse_bytes(f, capacity(slot) * 512) != 0
                        : exact_length(f, disk_bytes(slot)));
    if (ok) {
        r->slot = (unsigned)slot;
        ok = !pn_fseek(f, 2 * BD_SEC, 0) && read_all(f, data, BD_SEC) && bd_record(data, r) &&
             !pn_fseek(f, 7 * BD_SEC, 0) && read_all(f, data + BD_SEC, BD_SEC) &&
             equal(data, data + BD_SEC, BD_SEC);
    }
    return !pn_fclose(f) && ok;
}
static int bd_publish_edit(const char* dst, const char* name, const char* moving,
                           const struct pn_record* r, int prepare, uint8_t* scratch) {
    if (prepare ? !absent(moving) : !absent(dst))
        return 0;
    PN_FILE* log = pn_fopen(name, "rb");
    if (!log)
        return 0;
    struct bd_ticket h;
    if (!read_all(log, &h, sizeof(h)) || !bd_owner(&h, r, 0) || (prepare && h.from != r->os_id) ||
        !bd_walk(log, 0, 0, &h, scratch)) {
        pn_fclose(log);
        return 0;
    }
    if (prepare && pn_rename(dst, moving)) {
        pn_fclose(log);
        return absent(moving) ? 0 : -3;
    }
    PN_FILE* out = pn_fopen(moving, "r+b");
    struct bd_sparse* s = r->sparse ? pn_malloc(sizeof(*s)) : 0;
    int ok = out && (!r->sparse || (s && bd_sparse_open(out, s, capacity(r->slot) * 512))) &&
             bd_walk(log, out, s, &h, scratch);
    if (s)
        pn_free(s);
    if (out && pn_fclose(out))
        ok = 0;
    if (pn_fclose(log) || !ok || !absent(dst) || pn_rename(moving, dst))
        return -3;
    (void)pn_unlink(name);
    return 1;
}
static int bd_recover_edit(const char* file, const char* moving, int cx, struct pn_record* r) {
    char name[128];
    uint8_t* scratch = pn_malloc(CHUNK);
    int missing;
    int ok = scratch && bd_sibling(file, name, "update.pnvd.tns") &&
             bd_recover_owner(moving, cx, r, scratch) &&
             bd_publish_edit(file, name, moving, r, 0, scratch) == 1 &&
             bd_inspect(file, cx, r, 1, &missing);
    if (scratch)
        pn_free(scratch);
    return ok;
}
