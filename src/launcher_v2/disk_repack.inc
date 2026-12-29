/* SPDX-License-Identifier: MIT
 * Repack in logical order. Only an extent entirely free in the committed REL
 * allocation snapshot can disappear. Keep the journal homes too, including
 * the factory one at the end of the volume. Never infer usage from contents.
 */
static int bd_plan_sparse(struct bd_job* j, struct sp_map* out) {
    struct bd_install u = {.j = j, .maps = j->temp + CHUNK, .meta = j->temp + CHUNK + 6 * BD_SEC};
    if (!bd_load_banks(&u) || !u.index_at || u.index_at >= j->sectors)
        return 0;
    for (unsigned k = 0; k < j->maps; ++k) {
        const uint8_t* map = u.maps + k * BD_SEC + 8;
        for (unsigned i = 0; i < 8160; ++i) {
            unsigned lba = k * 8160 + i;
            if (lba >= j->sectors)
                break;
            if (lba && (map[i >> 2] & (3u << (2 * (i & 3)))))
                out->slot[(lba - 1) / 32] = 1;
        }
    }
    out->slot[(u.index_at - 1) / 32] = 1;
    for (unsigned lba = u.map_at[0]; lba <= u.map_at[1] + j->maps; ++lba)
        out->slot[(lba - 1) / 32] = 1;
    for (unsigned k = 0; k < 2; ++k) {
        const uint8_t* q = j->temp + (1 + k * 5) * BD_SEC;
        unsigned start = bd_u32(q + 32), n = bd_u32(q + 36);
        for (unsigned lba = start; lba < start + n; ++lba)
            if (lba)
                out->slot[(lba - 1) / 32] = 1;
    }
    out->tag = SP_MAGIC;
    for (unsigned k = 0; k < j->sectors / 32; ++k) {
        if (j->sparse && !j->sparse->active->slot[k])
            out->slot[k] = 0;
        if (out->slot[k])
            out->slot[k] = (uint16_t)++out->used;
    }
    out->crc = sp_sum(out);
    return 1;
}
#include "disk_compact.inc"
/* Sparse to fixed needs every byte of the final volume. Stream the fully
 * materialized target without rewriting the original sparse source. */
static int bd_stream_disk(struct bd_job* j) {
    sp_mark(j->temp, 0);
    if (!bd_raw_write(j->output, j->temp, SP_HEAD))
        return 0;
    unsigned done = SP_HEAD;
    while (done < j->ui->total_bytes) {
        unsigned left = j->ui->total_bytes - done;
        unsigned n = left < SP_BLOCK ? left : SP_BLOCK;
        if (!bd_read(j, done / BD_SEC, n / BD_SEC, j->temp) || !bd_raw_write(j->output, j->temp, n))
            return 0;
        done += n;
        j->ui->draw(j->ui, 1, done);
    }
    return 1;
}
static int pn_repack(struct pn_disk_progress* ui, const struct pn_record* r,
                     const struct pnnest_handoff* host, int sparse) {
    char tmp[128], old[128];
    if (!bd_sibling(ui->live, tmp, "partial.pnvd.tns") ||
        !bd_sibling(ui->live, old, "rollback.pnvd.tns") || !bd_discard(tmp, ui->cx, r->id, 0) ||
        !bd_discard(old, ui->cx, r->id, 1))
        return 0;
    unsigned bytes = sizeof(struct bd_job) + sizeof(struct sp_map);
    struct bd_job* j = pn_malloc(bytes);
    if (!j)
        return 0;
    memset(j, 0, bytes);
    j->ui = ui;
    j->sectors = capacity(r->slot) * 512;
    j->maps = r->slot + 2;
    struct sp_map* out = sparse ? (struct sp_map*)(j + 1) : 0;
    int result = 0;
    j->input = pn_fopen(ui->live, "rb");
    if (!j->input)
        goto finish;
    if (r->sparse) {
        j->sparse = pn_malloc(sizeof(*j->sparse));
        if (!j->sparse || !bd_sparse_open(j->input, j->sparse, j->sectors))
            goto finish;
    }
    if (!bd_clean_prefix(j, r) || (out && !bd_plan_sparse(j, out)))
        goto finish;
    if (out) {
        result = bd_in_place(j, r, host, out);
        goto finish;
    }
    unsigned total = disk_bytes(r->slot);
    if (pnnest_disk_space31(host, total + SP_KEEP)) {
        result = -2;
        goto finish;
    }
    j->output = pn_fopen(tmp, "wb");
    if (!j->output)
        goto finish;
    ui->buffer = j->temp;
    ui->size = sizeof(j->temp);
    ui->total_bytes = total;
    ui->operation = PN_CONVERT;
    ui->draw(ui, 0, 0);
    int ok = bd_stream_disk(j);
    if (pn_fclose(j->output))
        ok = 0;
    if (pn_fclose(j->input))
        ok = 0;
    j->input = 0;
    int missing;
    struct pn_record check;
    if (ok && bd_inspect(tmp, ui->cx, &check, 1, &missing) && check.id == r->id &&
        check.slot == r->slot && check.os_id == r->os_id && check.sparse == (unsigned)sparse &&
        check.physical == total && !pn_rename(ui->live, old)) {
        if (!pn_rename(tmp, ui->live)) {
            pn_unlink(old);
            result = 1;
        } else if (pn_rename(old, ui->live))
            result = -3;
    }
    if (!result)
        pn_unlink(tmp);
    ui->draw(ui, 3, 0);
    ui->buffer = 0;
    ui->size = 0;
    ui->total_bytes = 0;
finish:
    if (j->input)
        pn_fclose(j->input);
    if (j->sparse)
        pn_free(j->sparse);
    pn_free(j);
    return result;
}
