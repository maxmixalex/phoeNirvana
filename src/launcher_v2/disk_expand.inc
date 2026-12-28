/* SPDX-License-Identifier: MIT
 * Growth can only change PNST's prefix, REL sector zero and the appended
 * region. Save those 12 original sectors. Neither the old allocation banks
 * nor any file extent is overwritten, so the plan is repeatable after a cut
 * even part way through replacing the prefix. Renaming the live disk to
 * expanding.pnvd.tns commits to completing the operation on the next scan.
 */
enum { BD_HEAD = (BD_HDR + 1) * BD_SEC };
struct bd_growth {
    uint8_t note[16 + BD_HEAD];
    struct bd_job job;
};
static int bd_growth_read(void* owner, uint32_t sector, uint32_t count, uint8_t* dst) {
    struct bd_growth* g = owner;
    if (sector <= BD_HDR) {
        unsigned n = BD_HDR + 1 - sector;
        if (n > count)
            n = count;
        memcpy(dst, g->note + 16 + sector * BD_SEC, n * BD_SEC);
        dst += n * BD_SEC;
        sector += n;
        count -= n;
    }
    return !count || bd_read(&g->job, sector, count, dst);
}
static unsigned bd_growth_crc(const uint8_t* p) {
    return pncp_crc32_extend(bd_crc(p, 12), p + 16, BD_HEAD);
}
static int bd_growth_save(const char* log, struct bd_growth* g) {
    int missing;
    PN_FILE* f = current(log, &missing);
    if (f) {
        /* Only reclaim our own abandoned log while a complete disk exists. */
        uint8_t header[8];
        int ours = read_all(f, header, sizeof(header)) && equal(header, g->note, sizeof(header));
        if (pn_fclose(f) || !ours || pn_unlink(log))
            return 0;
    } else if (!missing)
        return 0;
    f = pn_fopen(log, "wb");
    if (!f)
        return 0;
    unsigned n = sizeof(g->note);
    int ok = pn_fwrite(g->note, 1, n, f) == n && !pn_ferror(f);
    if (pn_fclose(f) || !ok) {
        pn_unlink(log);
        return 0;
    }
    return 1;
}
/* Verify before the first write that the interrupted file belongs to this
 * transaction. Each changed byte may be either side of the prefix write. */
static int bd_growth_matches(struct bd_growth* g, int before, int after) {
    struct bd_job* j = &g->job;
    uint8_t* p = j->temp + sizeof(j->temp) - BD_SEC;
    if (!j->sparse && (pn_fseek(j->input, disk_bytes(before) - 1, 0) || !read_all(j->input, p, 1) ||
                       pn_fseek(j->input, disk_bytes(after), 0) || !at_end(j->input)))
        return 0;
    for (unsigned k = 0; k <= BD_HDR; ++k) {
        if (!bd_read(j, k, 1, p))
            return 0;
        for (unsigned i = 0; i < BD_SEC; ++i) {
            unsigned off = k * BD_SEC + i;
            if (p[i] != g->note[16 + off] && p[i] != j->temp[off])
                return 0;
        }
    }
    return 1;
}
static int bd_growth_write(struct bd_job* j, const char* moving, int before, int after) {
    uint8_t* maps = j->temp + BD_HEAD;
    unsigned n = 2 * (after + 3) * BD_SEC;
    unsigned bytes = disk_bytes(after) - disk_bytes(before);
    PN_FILE* f = pn_fopen(moving, "r+b");
    if (!f)
        return 0;
    int ok;
    if (j->sparse) {
        ok = bd_store(&f, j->sparse, moving, disk_bytes(before), maps, n, 0);
        if (!f)
            return 0;
    } else {
        ok = !pn_fseek(f, disk_bytes(before), 0) && pn_fwrite(maps, 1, n, f) == n && !pn_ferror(f);
        memset(maps, 0, CHUNK);
        while (ok && n < bytes) {
            unsigned size = bytes - n > CHUNK ? CHUNK : bytes - n;
            ok = pn_fwrite(maps, 1, size, f) == size && !pn_ferror(f);
            n += size;
            if (j->ui)
                j->ui->draw(j->ui, 1, n);
        }
    }
    /* Do not publish new geometry until its entire backing region is closed. */
    if (pn_fclose(f) || !ok)
        return 0;
    f = pn_fopen(moving, "r+b");
    if (!f)
        return 0;
    ok = pn_fwrite(j->temp, 1, BD_HEAD, f) == BD_HEAD && !pn_ferror(f);
    return !pn_fclose(f) && ok;
}
static int bd_expand(const char* path, int cx, struct pn_record* r, int target,
                     struct pn_disk_progress* ui) {
    char log[128], moving[128];
    if (!bd_sibling(path, log, "expand.pnvd.tns") ||
        !bd_sibling(path, moving, "expanding.pnvd.tns") || !(ui ? absent(moving) : absent(path)))
        return 0;
    struct bd_growth* g = pn_malloc(sizeof(*g));
    if (!g)
        return 0;
    struct bd_job* j = &g->job;
    j->ui = ui;
    j->sparse = 0;
    uint8_t* head = g->note + 16;
    int ok = 0;
    if (ui) {
        PN_FILE* f = pn_fopen(path, "rb");
        if (!f)
            goto out;
        ok = read_all(f, head, BD_HEAD);
        if (pn_fclose(f))
            ok = 0;
        if (!ok)
            goto out;
        memcpy(g->note, "PNG1", 4);
        bd_set(g->note + 4, r->id);
        bd_set(g->note + 8, (unsigned)target);
        bd_set(g->note + 12, bd_growth_crc(g->note));
    } else {
        PN_FILE* f = pn_fopen(log, "rb");
        if (!f)
            goto out;
        ok = read_all(f, g->note, sizeof(g->note)) && at_end(f) &&
             equal(g->note, (const uint8_t*)"PNG1", 4) &&
             bd_u32(g->note + 12) == bd_growth_crc(g->note);
        if (pn_fclose(f))
            ok = 0;
        if (!ok)
            goto out;
        target = (int)bd_u32(g->note + 8);
    }
    int sparse = sp_header(head);
    if (sparse)
        sp_mark(head, 0);
    int before = bd_slot(head, cx);
    struct pnst_identity id;
    struct pn_record old = {.slot = (unsigned)before};
    ok = before >= 0 && target > before && (unsigned)target < PN_DISK_COUNT &&
         !pnst_validate_header(head, BD_SEC, disk_bytes(before), 0, 0, &id) &&
         bd_record(head + BD_HDR * BD_SEC, &old) && old.id == bd_u32(g->note + 4);
    if (!ok)
        goto out;
    j->input = pn_fopen(ui ? path : moving, "rb");
    if (!j->input) {
        ok = 0;
        goto out;
    }
    const uint8_t (*ids)[32] = pn_disk_id;
#ifdef PN_UNIFIED
    if (cx)
        ids = pn_cx_disk_id;
#endif
    struct pn_copy_io io = {bd_growth_read, 0, g};
    if (sparse) {
        j->sparse = pn_malloc(sizeof(*j->sparse));
        ok = j->sparse && bd_sparse_open(j->input, j->sparse, capacity(ui ? before : target) * 512);
    }
    ok = ok && pn_grow_plan(&io, j->temp, ids[before], ids[target]);
    if (ok && sparse) {
        sp_mark(head, 1);
        sp_mark(j->temp, 1);
    }
    ok = ok && (ui ? (sparse || exact_length(j->input, disk_bytes(before)))
                   : bd_growth_matches(g, before, target));
    if (pn_fclose(j->input))
        ok = 0;
    if (!ok)
        goto out;
    if (ui) {
        ui->buffer = j->temp;
        ui->size = sizeof(j->temp);
        ui->total_bytes =
            sparse ? BD_HEAD + 2u * (target + 3) * BD_SEC : disk_bytes(target) - disk_bytes(before);
        ui->operation = sparse ? PN_RAISE_LIMIT : PN_EXPAND;
        ui->draw(ui, 0, 0);
        ok = bd_growth_save(log, g) && !pn_rename(path, moving);
    }
    int missing;
    ok = ok && bd_growth_write(j, moving, before, target) &&
         bd_inspect(moving, cx, r, 1, &missing) && r->slot == (unsigned)target && r->id == old.id &&
         r->os_id == old.os_id && absent(path) && !pn_rename(moving, path);
    if (ok)
        pn_unlink(log);
    if (ui) {
        if (ok)
            ui->draw(ui, 1, ui->total_bytes);
        ui->draw(ui, 3, 0);
        ui->buffer = 0;
        ui->size = 0;
        ui->total_bytes = 0;
    }
out:
    if (j->sparse)
        pn_free(j->sparse);
    pn_free(g);
    return ok;
}
static int bd_expand_recover(const char* path, int cx, struct pn_record* r) {
    return bd_expand(path, cx, r, 0, 0);
}
static int pn_resize(int slot, struct pn_disk_progress* ui) {
    struct pn_record r;
    return pn_record_read(ui->live, ui->cx, &r) && bd_expand(ui->live, ui->cx, &r, slot, ui);
}
