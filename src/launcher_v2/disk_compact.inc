/* SPDX-License-Identifier: MIT
 * No second disk. The REL master and both PNST journals keep their offsets.
 * While 'packing' owns the disk the old layout must never be mounted. After
 * all data and both maps are closed, 'trimming' only needs a shorter EOF.
 */
extern int pn_file_size(const char*);
extern int pn_shrink_file(const char*, unsigned, unsigned);
struct bd_pack {
    uint8_t tag[8];
    uint32_t id, os, slot, before, sparse, crc;
    uint8_t reserved[BD_SEC - 32];
    uint8_t header[BD_SEC];
    struct sp_map from, to;
};
struct bd_redo {
    uint32_t sequence, crc;
    uint8_t pad[BD_SEC - 8];
};
struct bd_paths {
    char log[128], moving[128], trim[128];
};
_Static_assert(sizeof(struct bd_pack) == 6 * BD_SEC, "packing journal");
_Static_assert(sizeof(struct bd_redo) == BD_SEC, "redo header");
static int bd_names(const char* path, struct bd_paths* n) {
    return bd_sibling(path, n->log, "pack.pnvd.tns") &&
           bd_sibling(path, n->moving, "packing.pnvd.tns") &&
           bd_sibling(path, n->trim, "trimming.pnvd.tns");
}
static int bd_slice(const char* path, unsigned at, void* data, unsigned size, int writing) {
    PN_FILE* f = pn_fopen(path, writing ? "r+b" : "rb");
    if (!f)
        return 0;
    int ok =
        !pn_fseek(f, at, 0) && (writing ? bd_raw_write(f, data, size) : read_all(f, data, size));
    return !pn_fclose(f) && ok;
}
static unsigned bd_pack_sum(struct bd_pack* p) {
    unsigned saved = p->crc;
    p->crc = 0;
    unsigned crc = bd_crc((uint8_t*)p, sizeof(*p));
    p->crc = saved;
    return crc;
}
/* A sparse job never moves a live source into another live source. Preserve
 * the existing low slots and fill holes only from beyond the new end. So a
 * cut during any of these writes needs no per-block redo data. */
static void bd_fill_holes(struct bd_pack* p) {
    uint32_t occupied[SP_COUNT / 32] = {0};
    for (unsigned i = 0; i < SP_COUNT; i++) {
        unsigned v = p->from.slot[i];
        if (p->to.slot[i] && v && v <= p->to.used) {
            p->to.slot[i] = (uint16_t)v;
            occupied[(v - 1) >> 5] |= 1u << ((v - 1) & 31);
        }
    }
    unsigned next = 0;
    for (unsigned i = 0; i < SP_COUNT; i++)
        if (p->to.slot[i] && p->from.slot[i] > p->to.used) {
            while (occupied[next >> 5] & (1u << (next & 31)))
                next++;
            p->to.slot[i] = (uint16_t)++next;
        }
    p->to.crc = sp_sum(&p->to);
}
enum { BD_BANK = SP_BLOCK + BD_SEC };
static unsigned bd_redo_sum(const struct bd_pack* p, unsigned seq, const uint8_t* bytes) {
    return pncp_crc32_extend(p->crc ^ seq, bytes, SP_BLOCK);
}
static int bd_save_plan(const struct bd_paths* n, struct bd_pack* p, uint8_t* buf) {
    if (!absent(n->log)) {
        /* An interruption before the first or after the final rename may
         * leave our own inactive plan. Never overwrite an unrelated file. */
        /* The complete live file was inspected and neither intermediate
         * name exists. A short first write can leave only a plan prefix. */
        int length = pn_file_size(n->log);
        if (length < 0 || (unsigned)length > sizeof(*p) + 2 * BD_BANK + 1)
            return 0;
        unsigned check = (unsigned)length < 12 ? (unsigned)length : 12;
        if ((check && (!bd_slice(n->log, 0, buf, check, 0) || !equal(buf, (uint8_t*)p, check))) ||
            pn_unlink(n->log))
            return 0;
    }
    PN_FILE* log = pn_fopen(n->log, "wb");
    if (!log)
        return 0;
    int ok = bd_raw_write(log, p, sizeof(*p));
    unsigned length = sizeof(*p);
    if (!p->sparse) {
        /* Two alternating redo banks. Sequence 0 represents the pristine
         * disk. Never overwrite the last good bank during an interrupted move. */
        memset(buf, 0, SP_BLOCK);
        struct bd_redo mark = {0};
        mark.crc = bd_redo_sum(p, 0, buf);
        for (unsigned i = 0; ok && i < 2; i++)
            ok = bd_raw_write(log, &mark, sizeof(mark)) && bd_raw_write(log, buf, SP_BLOCK);
        length += 2 * BD_BANK;
    }
    ok = ok && bd_raw_write(log, ".", 1);
    if (pn_fclose(log) || !ok) {
        pn_unlink(n->log);
        return 0;
    }
    /* Test the real host API before giving up the bootable name. */
    if (pn_shrink_file(n->log, length + 1, length)) {
        pn_unlink(n->log);
        return -4;
    }
    return bd_slice(n->log, 0, buf, sizeof(*p), 0) && equal(buf, (uint8_t*)p, sizeof(*p));
}
static int bd_checkpoint(const char* path, const struct bd_pack* p, uint8_t* bytes, unsigned seq,
                         int write) {
    unsigned offset = sizeof(*p) + (seq & 1) * BD_BANK;
    struct bd_redo r = {0};
    PN_FILE* f = pn_fopen(path, write ? "r+b" : "rb");
    if (!f)
        return -1;
    int ok = !pn_fseek(f, offset, 0);
    if (write) {
        r.sequence = seq;
        r.crc = bd_redo_sum(p, seq, bytes);
        ok = ok && bd_raw_write(f, &r, sizeof(r)) && bd_raw_write(f, bytes, SP_BLOCK);
    } else {
        ok = ok && read_all(f, &r, sizeof(r)) && read_all(f, bytes, SP_BLOCK);
    }
    if (pn_fclose(f) || !ok)
        return -1;
    if (!write && (r.sequence > p->to.used || (r.sequence && ((r.sequence ^ seq) & 1)) ||
                   r.crc != bd_redo_sum(p, r.sequence, bytes)))
        return -2;
    return (int)r.sequence;
}
static int bd_pack_data(struct bd_pack* p, const struct bd_paths* n, uint8_t* bytes,
                        struct pn_disk_progress* ui) {
    unsigned blocks = capacity(p->slot) * 16;
    unsigned head = 0, resume = 0;
    if (!p->sparse) {
        /* In a fixed file the first gap divides right-moving (+8 KiB) and
         * left-moving (-56 KiB or more) regions. Work away from that gap.
         * A block may overlap itself, hence the redo banks. */
        while (head < blocks && p->to.slot[head])
            head++;
        int a = bd_checkpoint(n->log, p, bytes, 0, 0), b = bd_checkpoint(n->log, p, bytes, 1, 0);
        if (a == -1 || b == -1 || (a < 0 && b < 0))
            return 0;
        resume = (unsigned)(a > b ? a : b);
        if (resume && bd_checkpoint(n->log, p, bytes, resume, 0) != (int)resume)
            return 0;
    }
    unsigned seq = 0;
    for (unsigned i = 0; i < blocks; i++) {
        unsigned k = i < head ? head - 1 - i : i;
        unsigned dest = p->to.slot[k];
        if (!dest)
            continue;
        seq++;
        unsigned to = SP_DATA + (dest - 1) * SP_BLOCK;
        if (p->sparse) {
            unsigned old = p->from.slot[k];
            if (!old)
                return 0;
            if (old == dest)
                continue;
            if (old <= p->to.used ||
                !bd_slice(n->moving, SP_DATA + (old - 1) * SP_BLOCK, bytes, SP_BLOCK, 0))
                return 0;
        } else {
            if (seq < resume)
                continue;
            if (seq != resume) {
                unsigned size = k + 1 == blocks ? SP_BLOCK - BD_SEC : SP_BLOCK;
                if (!bd_slice(n->moving, SP_HEAD + k * SP_BLOCK, bytes, size, 0))
                    return 0;
                if (size < SP_BLOCK)
                    memset(bytes + size, 0, SP_BLOCK - size);
                if (bd_checkpoint(n->log, p, bytes, seq, 1) != (int)seq)
                    return 0;
            }
        }
        if (!bd_slice(n->moving, to, bytes, SP_BLOCK, 1))
            return 0;
        if (ui)
            ui->draw(ui, 1, SP_DATA + seq * SP_BLOCK);
    }
    /* Re-open reads use the immutable plan even after a torn map write. */
    if (!bd_slice(n->moving, SP_HEAD, &p->to, SP_TABLE, 1) ||
        !bd_slice(n->moving, SP_HEAD + SP_TABLE, &p->to, SP_TABLE, 1) ||
        !bd_slice(n->moving, 0, p->header, BD_SEC, 1))
        return 0;
    if (ui)
        ui->draw(ui, 1, sp_end(&p->to));
    return !pn_rename(n->moving, n->trim);
}
static int bd_finish_pack(const char* path, const struct bd_paths* names, int cx,
                          struct pn_record* r, struct bd_pack* p) {
    unsigned end = sp_end(&p->to);
    unsigned before = p->before > end ? p->before : end;
    if (pn_shrink_file(names->trim, before, end) || !absent(path))
        return 0;
    int missing;
    if (!bd_inspect(names->trim, cx, r, 1, &missing) || r->id != p->id || r->os_id != p->os ||
        !r->sparse || r->physical != end || pn_rename(names->trim, path))
        return 0;
    pn_unlink(names->log);
    return 1;
}
static int bd_resume_pack(const char* path, int cx, struct pn_record* r) {
    struct bd_paths n;
    if (!bd_names(path, &n))
        return 0;
    int moving = !absent(n.moving);
    int trimming = !absent(n.trim);
    if (moving == trimming)
        return 0;
    struct bd_pack* p = pn_malloc(sizeof(*p) + SP_BLOCK);
    if (!p)
        return 0;
    uint8_t* bytes = (uint8_t*)(p + 1);
    int ok = bd_slice(n.log, 0, p, sizeof(*p), 0) && equal(p->tag, (const uint8_t*)"PNPACK01", 8) &&
             p->crc == bd_pack_sum(p) && p->slot < PN_DISK_COUNT && p->sparse < 2 &&
             bd_slot(p->header, cx) == (int)p->slot && sp_header(p->header);
    if (ok) {
        unsigned sectors = capacity(p->slot) * 512;
        r->slot = p->slot;
        ok = sp_good(&p->to, sectors) && (!p->sparse || sp_good(&p->from, sectors)) &&
             bd_slice(moving ? n.moving : n.trim, BD_HDR * BD_SEC, bytes, BD_SEC, 0) &&
             bd_record(bytes, r) && r->id == p->id && r->os_id == p->os;
        if (ok && moving) {
            int actual = pn_file_size(n.moving);
            ok = actual > 0 && (unsigned)actual >= p->before &&
                 ((unsigned)actual <= p->before || (unsigned)actual <= sp_end(&p->to)) &&
                 bd_pack_data(p, &n, bytes, 0);
        }
        if (ok)
            ok = bd_finish_pack(path, &n, cx, r, p);
    }
    pn_free(p);
    return ok;
}
static int bd_in_place(struct bd_job* j, const struct pn_record* r,
                       const struct pnnest_handoff* host, struct sp_map* target) {
    const char* path = j->ui->live;
    struct bd_paths n;
    if (!bd_names(path, &n) || !absent(n.moving) || !absent(n.trim))
        return 0;
    struct bd_pack* p = pn_malloc(sizeof(*p));
    if (!p)
        return 0;
    memset(p, 0, sizeof(*p));
    memcpy(p->tag, "PNPACK01", 8);
    p->id = r->id;
    p->os = r->os_id;
    p->slot = r->slot;
    p->sparse = r->sparse;
    memcpy(p->header, j->temp, BD_SEC);
    sp_mark(p->header, 1);
    memcpy(&p->to, target, SP_TABLE);
    if (p->sparse) {
        memcpy(&p->from, j->sparse->active, SP_TABLE);
        bd_fill_holes(p);
    }
    int result = 0;
    int closed = pn_fclose(j->input);
    j->input = 0;
    int size = pn_file_size(path);
    if (closed || size <= 0 || (unsigned)size < r->physical ||
        (unsigned)size - r->physical > (p->sparse ? SP_BLOCK : 0))
        goto finish;
    p->before = (unsigned)size;
    unsigned end = sp_end(target);
    if (p->sparse && end >= p->before) {
        result = 2;
        goto finish;
    }
    unsigned workspace = sizeof(*p) + 1 + (p->sparse ? 0 : 2 * BD_BANK);
    if (pnnest_disk_space31(host, workspace + (end > p->before ? end - p->before : 0))) {
        result = -2;
        goto finish;
    }
    p->crc = bd_pack_sum(p);
    result = bd_save_plan(&n, p, j->temp);
    if (result != 1)
        goto finish;
    if (pn_rename(path, n.moving)) {
        pn_unlink(n.log);
        result = 0;
        goto finish;
    }
    struct pn_disk_progress* ui = j->ui;
    ui->operation = p->sparse ? PN_RECLAIM : PN_CONVERT;
    ui->buffer = j->temp;
    ui->size = SP_BLOCK;
    ui->total_bytes = end;
    ui->draw(ui, 0, 0);
    struct pn_record after;
    result =
        bd_pack_data(p, &n, j->temp, ui) && bd_finish_pack(path, &n, ui->cx, &after, p) ? 1 : -3;
    ui->draw(ui, 3, 0);
    ui->buffer = 0;
    ui->size = 0;
    ui->total_bytes = 0;
finish:
    pn_free(p);
    return result;
}
