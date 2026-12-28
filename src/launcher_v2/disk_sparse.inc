/* SPDX-License-Identifier: MIT
 * Host-side access to the same PNVD extent map used by the resident. Only
 * the selected volume holds a map while it is being edited. */
struct bd_sparse {
    struct sp_map banks[2];
    struct sp_map* active;
};
static int bd_sparse_open(PN_FILE* file, struct bd_sparse* s, unsigned sectors) {
    if (pn_fseek(file, SP_HEAD, 0) || !read_all(file, s->banks, 2 * SP_TABLE))
        return 0;
    s->active = sp_choose(s->banks, s->banks + 1, sectors);
    if (!s->active)
        return 0;
    unsigned end = sp_end(s->active);
    uint8_t byte;
    /* A single incomplete, unpublished allocation at EOF is reusable. */
    if (pn_fseek(file, end - 1, 0) || !read_all(file, &byte, 1))
        return 0;
    if (at_end(file))
        return 1;
    if (pn_ferror(file))
        return 0;
    /* Original stdio may refuse a seek past a short final extent. */
    struct sp_map* scratch = s->banks + (s->active == s->banks);
    for (unsigned left = SP_BLOCK - 1; left;) {
        unsigned n = left > SP_TABLE ? SP_TABLE : left;
        if (pn_fread(scratch, 1, n, file) != n)
            return !pn_ferror(file);
        left -= n;
    }
    return at_end(file);
}
unsigned pn_sparse_bytes(PN_FILE* file, unsigned sectors) {
    struct bd_sparse* s = pn_malloc(sizeof(*s));
    if (!s)
        return 0;
    unsigned n = bd_sparse_open(file, s, sectors) ? sp_end(s->active) : 0;
    pn_free(s);
    return n;
}
static int bd_raw_write(PN_FILE* f, const void* data, unsigned n) {
    return pn_fwrite(data, 1, n, f) == n && !pn_ferror(f);
}
static int bd_sparse_barrier(PN_FILE** file, const char* name) {
    int rc = pn_fclose(*file);
    *file = rc ? 0 : pn_fopen(name, "r+b");
    return *file != 0;
}
static int bd_sparse_reserve(struct bd_sparse* s, PN_FILE** file, const char* name, unsigned k) {
    struct sp_map* m = s->active;
    if (k >= SP_COUNT || m->used >= SP_COUNT || pn_fseek(*file, sp_end(m), 0))
        return 0;
    unsigned other = m == s->banks;
    struct sp_map* blank = s->banks + other;
    memset(blank, 0, SP_TABLE);
    for (unsigned i = 0; i < SP_BLOCK / SP_TABLE; i++)
        if (!bd_raw_write(*file, blank, SP_TABLE))
            return 0;
    if (!bd_sparse_barrier(file, name))
        return 0;
    m->slot[k] = (uint16_t)++m->used;
    m->crc = sp_sum(m);
    for (unsigned i = 0; i < 2; i++)
        if (pn_fseek(*file, SP_HEAD + (other ^ i) * SP_TABLE, 0) ||
            !bd_raw_write(*file, m, SP_TABLE) || !bd_sparse_barrier(file, name))
            return 0;
    return 1;
}
static int bd_store(PN_FILE** file, struct bd_sparse* s, const char* name, unsigned at,
                    const uint8_t* src, unsigned bytes, const struct pnnest_handoff* host) {
    if (!s)
        return !pn_fseek(*file, at, 0) && bd_raw_write(*file, src, bytes);
    while (bytes) {
        unsigned n = sp_span(at, bytes);
        if (at >= SP_HEAD && sp_index(at) >= SP_COUNT)
            return 0;
        unsigned pos = sp_position(s->active, at);
        if (pos == ~0u) {
            if (!name || (host && pnnest_disk_space31(host, SP_BLOCK + SP_KEEP)) ||
                !bd_sparse_reserve(s, file, name, sp_index(at)))
                return 0;
            pos = sp_position(s->active, at);
        }
        if (pn_fseek(*file, pos, 0) || !bd_raw_write(*file, src, n))
            return 0;
        src += n;
        at += n;
        bytes -= n;
    }
    return 1;
}
static int bd_sparse_fetch(struct bd_sparse* s, PN_FILE* file, unsigned at, uint8_t* dst,
                           unsigned bytes) {
    if (!s)
        return !pn_fseek(file, at, 0) && read_all(file, dst, bytes);
    while (bytes) {
        if (at >= SP_HEAD && sp_index(at) >= SP_COUNT)
            return 0;
        unsigned n = sp_span(at, bytes), pos = sp_position(s->active, at);
        if (pos == ~0u)
            memset(dst, 0, n);
        else if (pn_fseek(file, pos, 0) || !read_all(file, dst, n))
            return 0;
        at += n;
        dst += n;
        bytes -= n;
    }
    return 1;
}
static unsigned bd_sparse_chunks(unsigned used) {
    return (used - 1 + 31) / 32;
}
static unsigned bd_sparse_size(const struct bd_job* j) {
    unsigned chunks = bd_sparse_chunks(j->used);
    return SP_DATA + (chunks + (chunks < j->sectors / 32)) * SP_BLOCK;
}
/* Fresh records are emitted sequentially and remain hidden until close.
 * Only zero-pad the last allocated extent. */
static int bd_sparse_finish(struct bd_job* j) {
    struct sp_map* m = (struct sp_map*)j->temp;
    unsigned chunks = bd_sparse_chunks(j->used);
    if (!chunks || chunks > SP_COUNT || j->progress != (j->used + BD_HDR) * BD_SEC)
        return 0;
    memset(j->temp, 0, SP_BLOCK);
    unsigned pad = chunks * SP_BLOCK - (j->progress - SP_HEAD);
    if (pad && !bd_raw_write(j->output, j->temp, pad))
        return 0;
    /* PNST replays a real write of the factory journal at the end
     * of the volume even on the first mount. Keep its home allocated. */
    unsigned last = j->sectors / 32 - 1;
    if (chunks <= last && !bd_raw_write(j->output, j->temp, SP_BLOCK))
        return 0;
    m->tag = SP_MAGIC;
    m->used = chunks;
    for (unsigned i = 0; i < chunks; i++)
        m->slot[i] = (uint16_t)(i + 1);
    if (chunks <= last)
        m->slot[last] = (uint16_t)++m->used;
    m->crc = sp_sum(m);
    if (pn_fseek(j->output, SP_HEAD, 0) || !bd_raw_write(j->output, m, SP_TABLE) ||
        !bd_raw_write(j->output, m, SP_TABLE))
        return 0;
    j->progress = (BD_HDR + j->sectors) * BD_SEC;
    return 1;
}
