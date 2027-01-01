/* SPDX-License-Identifier: MIT
 * Only the two small directories and the OS header are read during discovery.
 * The input streams are gathered in their decode order before host detach. */
#include "boot_package.h"
#include "../../legacy/CM24/source/boot/include/pn_platform_identity.h"
#include "pn_compressed.h"
#include "pn_unified.h"
#include <string.h>
extern void* pn_malloc(uint32_t);
extern void pn_free(void*);
extern void* pn_fopen(const char*, const char*);
extern int pn_fclose(void*), pn_fseek(void*, long, int);
extern uint32_t pn_fread(void*, uint32_t, uint32_t, void*);
struct os {
    char magic[8];
    uint32_t id, body, inverse, disk, length, mask, resources, files_crc;
    uint8_t identity[32], pad[52];
    uint32_t crc;
};
_Static_assert(sizeof(struct os) == 128, "PNOS header");
struct part {
    uint32_t id, off, n, prefix;
};
/* Stream the directory in the original 32-slot working set. Only the
 * final page carries the trailer. The CRC covers all pages and mode. */
enum { PAGE_SLOTS = 32 };
struct index {
    char magic[8];
    struct part parts[PAGE_SLOTS];
    uint32_t mode, crc;
};
enum { HOST_SLOTS = 12, HOST_BYTES = 16 + HOST_SLOTS * sizeof(struct part) };
_Static_assert(sizeof(struct index) == 528, "Runtime directory");
_Static_assert(PN_RUNTIME_SLOTS == 3 * PAGE_SLOTS, "PNGUES09 directory");
#define GUEST_TAG "PNGUES09"
struct link_block {
    uint32_t base, length, offset, packed;
};
enum {
    RECORD_BYTES = 4 + 64,
    DESCRIPTOR_BYTES = 128 + 12 + sizeof(struct link_block) + 4,
    GUEST_LIMIT = 16u << 20
};
_Static_assert(sizeof(struct pn_runtime_profile) == 64, "Guest profile");
struct plan {
    struct pn_runtime_profile profile;
    struct os os;
    char guest[128], host[128];
    struct part g, h;
    uint32_t checksum, sparse, pool_start;
};
#if defined(PN_DEBUG_ALLOW_CAS) && PN_DEBUG_ALLOW_CAS
#define CATALOG_MODE 1u
#else
#define CATALOG_MODE 0u
#endif
static int same8(const char* a, const char* b) {
    for (unsigned i = 0; i < 8; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}
static int read_at(const char* path, uint32_t offset, void* out, unsigned bytes) {
    void* f = pn_fopen(path, "rb");
    if (!f)
        return 0;
    int ok = (!offset || !pn_fseek(f, offset, 0)) && pn_fread(out, 1, bytes, f) == bytes;
    return !pn_fclose(f) && ok;
}
/* Family selects the host ABI. The edition comes from the board profile,
 * independently of its RAM size, stock version or the path of the PNOS. */
static int compatible(const struct pn_disk_progress* ui, uint32_t family, uint32_t id) {
    const uint32_t product = ui->product, edition = id >> 24;
    if (family != PN_BOARD_MODEL(product) || family != (ui->cx ? 1u : 2u))
        return 0;
#if defined(PN_DEBUG_ALLOW_CAS) && PN_DEBUG_ALLOW_CAS
    if (product == PN_BOARD_CX && edition == 0x1eu)
        return 1;
#endif
    return (edition == 0x1du || edition == 0x1eu || edition == 0x1fu) &&
           pn_board_matches_guest(product, edition == 0x1eu);
}
static int valid(const struct part* p) {
    return p->id && p->off >= HOST_BYTES && p->off < 16u << 20 && p->n && p->n < 8u << 20;
}
/* One resident per host memory layout. No positional relationship to
 * the guest directory, and never fall back to a different layout. */
static int resident(const struct index* host, uint32_t family, struct part* selected) {
    const struct part* found = 0;
    for (unsigned i = 0; i < HOST_SLOTS; i++) {
        const struct part* part = &host->parts[i];
        if (part->id != family)
            continue;
        if (found || !valid(part) || part->prefix)
            return 0;
        found = part;
    }
    if (!found)
        return 0;
    *selected = *found;
    return 1;
}
static int header(const char* path, struct os* o) {
    return read_at(path, 0, o, sizeof(*o)) && same8(o->magic, "PNOS0001") &&
           o->crc == pncp_crc32_extend(0, o, 124) && o->id && o->body >= 12 &&
           o->body <= 16u << 20 && o->inverse <= 16u << 20 &&
           o->disk == 128 + o->body + o->inverse && o->length && o->length <= 16u << 20;
}
static int matches(const struct pn_runtime_profile* p, const struct os* o) {
    for (unsigned i = 0; i < sizeof(o->identity); ++i)
        if (p->identity[i] != o->identity[i])
            return 0;
    return 1;
}
/* Compact profiles are contiguous. Opening the menu only reads this
 * roster, never a descriptor, edit dictionary or guest code. */
static int discover(void* f, const struct pn_disk_progress* ui, struct pn_os_catalog* catalog,
                    unsigned rows, unsigned* count) {
    /* Read straight into the output array. The source stride includes a
     * checksum, so compaction can only move rows towards the front. */
    uint8_t* bytes = (uint8_t*)catalog->profiles;
    unsigned buffered = sizeof(catalog->profiles) / RECORD_BYTES;
    if (buffered > rows)
        buffered = rows;
    if (buffered && pn_fread(bytes, 1, buffered * RECORD_BYTES, f) != buffered * RECORD_BYTES)
        return 0;
    *count = 0;
    for (unsigned i = 0; i < rows; ++i) {
        struct {
            uint32_t checksum;
            struct pn_runtime_profile profile;
        } row;
        _Static_assert(sizeof(row) == RECORD_BYTES, "runtime row stride");
        if (i < buffered)
            memcpy(&row, bytes + i * RECORD_BYTES, RECORD_BYTES);
        else if (pn_fread(&row, 1, RECORD_BYTES, f) != RECORD_BYTES)
            return 0;
        unsigned id = catalog->ids[i];
        if (pncp_crc32_extend(pncp_crc32_extend(0, &id, 4), &row.profile, sizeof(row.profile)) !=
            row.checksum)
            return 0;
        if (compatible(ui, row.profile.family, id) && row.profile.label[0] &&
            !row.profile.label[27]) {
            catalog->profiles[*count] = row.profile;
            catalog->ids[(*count)++] = id;
        }
    }
    return 1;
}
/* Both readers use the identical match rule. Discovery reads each PNRT
 * only once, while installation and launch reopen the selected binding. */
static int profiles(const char* path, unsigned n, const struct pn_disk_progress* ui, struct plan* p,
                    struct pn_os_catalog* catalog) {
    if (n < 3 || path[n - 3] != '/' || path[n - 2] != 'o' || path[n - 1] != 's' ||
        n - 2 + sizeof("runtime/guest.pnrt.tns") > 128)
        return 0;
    memcpy(p->host, path, n - 2);
    memcpy(p->guest, path, n - 2);
    memcpy(p->host + n - 2, "runtime/host.pnrt.tns", sizeof("runtime/host.pnrt.tns"));
    memcpy(p->guest + n - 2, "runtime/guest.pnrt.tns", sizeof("runtime/guest.pnrt.tns"));
    struct index index;
    if (catalog)
        catalog->issue = PN_CATALOG_HOST;
    if (!read_at(p->host, 0, &index, HOST_BYTES) || !same8(index.magic, "PNHOST03") ||
        index.parts[HOST_SLOTS].off != pncp_crc32_extend(0, &index, HOST_BYTES - 4) ||
        !resident(&index, PN_BOARD_MODEL(ui->product), &p->h))
        return 0;
    p->sparse = index.parts[HOST_SLOTS].id & 1u;
    if (catalog) {
        catalog->sparse = p->sparse;
        catalog->issue = PN_CATALOG_GUEST;
    }
    void* f = pn_fopen(p->guest, "rb");
    if (!f)
        return 0;
    int ok = pn_fread(index.magic, 1, 8, f) == 8;
    if (ok && !same8(index.magic, GUEST_TAG)) {
        if (catalog)
            catalog->issue = PN_CATALOG_MISMATCH;
        ok = 0;
    }
    enum { slots = PN_RUNTIME_SLOTS, directory_bytes = 16 + slots * sizeof(struct part) };
    uint32_t crc = ok ? pncp_crc32_extend(0, index.magic, 8) : 0;
    unsigned count = 0, rows = 0, slot = 0;
    int seek = 0;
    for (unsigned i = 0; ok && i < slots; i++) {
        if (!(i % PAGE_SLOTS)) {
            int last = i + PAGE_SLOTS == slots;
            unsigned bytes = sizeof(index.parts) + (last ? 8 : 0);
            if ((seek && pn_fseek(f, 8 + i * sizeof(struct part), 0)) ||
                pn_fread((uint8_t*)&index + 8, 1, bytes, f) != bytes) {
                ok = 0;
                break;
            }
            seek = 0;
            crc = pncp_crc32_extend(crc, (uint8_t*)&index + 8, bytes - (last ? 4 : 0));
            if (last && (index.mode != CATALOG_MODE || index.crc != crc)) {
                if (catalog && index.mode != CATALOG_MODE)
                    catalog->issue = PN_CATALOG_MISMATCH;
                ok = 0;
                break;
            }
        }
        const struct part* g = &index.parts[i % PAGE_SLOTS];
        struct {
            uint32_t checksum;
            struct pn_runtime_profile profile;
        } row;
        if (!g->id)
            continue;
        if (!valid(g) || g->n <= 128 || !g->prefix || g->prefix >= g->n - 128 || i != rows ||
            g->off != directory_bytes + i * RECORD_BYTES + sizeof(row)) {
            ok = 0;
            break;
        }
        ++rows;
        if (catalog) {
            catalog->ids[count++] = g->id;
            continue;
        }
        if (g->id != p->os.id)
            continue;
        seek = 1;
        const struct pn_runtime_profile* profile = &row.profile;
        if (pn_fseek(f, g->off - sizeof(row), 0) ||
            pn_fread(&row, 1, sizeof(row), f) != sizeof(row) ||
            row.checksum !=
                pncp_crc32_extend(pncp_crc32_extend(0, &g->id, 4), profile, sizeof(*profile))) {
            ok = 0;
            break;
        }
        if (!compatible(ui, profile->family, g->id) || !profile->label[0] || profile->label[27] ||
            !matches(profile, &p->os))
            continue;
        p->profile = *profile;
        p->g = *g;
        slot = i;
        p->checksum = row.checksum;
        count++;
    }
    if (ok && catalog) {
        ok = discover(f, ui, catalog, count, &count);
    }
    if (pn_fclose(f) || !ok)
        return 0;
    if (!catalog) {
        unsigned descriptors = directory_bytes + rows * RECORD_BYTES;
        p->g.off = descriptors + slot * DESCRIPTOR_BYTES;
        p->pool_start = descriptors + rows * DESCRIPTOR_BYTES;
        return count == 1;
    }
    catalog->count = count;
    catalog->issue = PN_CATALOG_OK;
    return count != 0;
}
int pn_catalog_read(struct pn_os_catalog* catalog, const char* dir,
                    const struct pn_disk_progress* ui) {
    struct plan plan;
    unsigned n = 0;
    while (dir[n])
        n++;
    catalog->sparse = 0;
    catalog->count = 0;
    catalog->issue = PN_CATALOG_PATH;
    return profiles(dir, n, ui, &plan, catalog);
}
static void describe(const struct os* o, const struct pn_runtime_profile* p,
                     struct pn_os_info* info) {
    info->os_id = o->id;
    info->disk_offset = o->disk;
    info->disk_bytes = o->length;
    info->resource_mask = o->mask;
    info->resource_bytes = o->resources;
    memcpy(info->label, p->label, sizeof(info->label));
}
int pn_catalog_probe(struct pn_os_catalog* catalog, const char* path, struct pn_os_info* info) {
    struct os os;
    if (!header(path, &os))
        return 0;
    const struct pn_runtime_profile* selected = 0;
    for (unsigned i = 0; i < catalog->count; i++) {
        const struct pn_runtime_profile* p = catalog->profiles + i;
        if (catalog->ids[i] != os.id || !matches(p, &os))
            continue;
        if (selected)
            return 0;
        selected = p;
    }
    if (!selected)
        return 0;
    describe(&os, selected, info);
    return 1;
}
static unsigned plan(const char* path, const struct pn_disk_progress* ui, struct plan* p) {
    unsigned n = 0;
    for (unsigned i = 0; path[i]; i++)
        if (path[i] == '/')
            n = i;
    if (!header(path, &p->os) || !profiles(path, n, ui, p, 0))
        return 0;
    return p->g.n + p->os.body + p->h.n + (ui->cx ? p->os.inverse : 0u);
}
#ifdef PN_RESIDENT_SWITCH
int pn_switch_probe(const struct pn_disk_progress* ui, unsigned sparse) {
    struct plan p;
    return plan(ui->payload, ui, &p) && p.os.id == ui->os_id && (!sparse || p.sparse);
}
#endif
int pn_os_probe(const char* path, const struct pn_disk_progress* ui, struct pn_os_info* info) {
    struct plan p;
    if (!plan(path, ui, &p))
        return 0;
    describe(&p.os, &p.profile, info);
    return 1;
}
unsigned pn_boot_length(struct pn_disk_progress* ui) {
    struct plan p;
    return plan(ui->payload, ui, &p);
}
struct sink {
    struct pn_disk_progress* ui;
    void* owner;
    uint8_t* (*map)(void*, unsigned, unsigned*);
    unsigned size, done, crc;
};
static int transfer(struct sink* s, void* f, unsigned off, unsigned bytes, const uint8_t* memory) {
    if (!bytes)
        return 1;
    int ok = memory || !pn_fseek(f, off, 0);
    while (ok && bytes) {
        unsigned n = bytes < 65536 ? bytes : 65536;
        uint8_t* next = s->map(s->owner, s->done, &n);
        if (!next || !n || n > bytes || n > s->size - s->done ||
            (!memory && pn_fread(next, 1, n, f) != n)) {
            ok = 0;
            break;
        }
        if (memory) {
            memcpy(next, memory, n);
            memory += n;
        }
        if (s->done >= 128)
            s->crc = pncp_crc32_extend(s->crc, next, n);
        s->done += n;
        bytes -= n;
        if (s->ui)
            pn_image_progress(s->ui, s->done, s->size);
    }
    return ok;
}
static int copy_span(struct sink* s, void* f, unsigned off, unsigned bytes) {
    return transfer(s, f, off, bytes, 0);
}
/* A single standard LZ4 block with an external dictionary. A match may
 * start in the dictionary, cross its end and overlap its own output.
 * The directory bounds input, output and dictionary to 65535 bytes each. */
static int run_length(const uint8_t** p, const uint8_t* end, unsigned* length) {
    if (*length == 15) {
        unsigned v;
        do {
            if (*p == end)
                return 0;
            v = *(*p)++;
            *length += v;
        } while (v == 255);
    }
    return 1;
}
static int expand_edits(const uint8_t* p, unsigned size, const uint8_t* base, unsigned length,
                        uint8_t* dst, unsigned bytes) {
    const uint8_t* end = p + size;
    unsigned done = 0;
    while (p < end) {
        unsigned token = *p++, literal = token >> 4, match = token & 15;
        if (!run_length(&p, end, &literal) || literal > (unsigned)(end - p) ||
            literal > bytes - done)
            return 0;
        memcpy(dst + done, p, literal);
        done += literal;
        p += literal;
        if (p == end)
            return done == bytes;
        if (end - p < 2)
            return 0;
        unsigned distance = p[0] + (p[1] << 8);
        p += 2;
        if (!distance || distance > length + done || !run_length(&p, end, &match) ||
            match + 4 > bytes - done)
            return 0;
        for (unsigned n = match + 4; n; --n, ++done)
            dst[done] = distance > done ? base[length + done - distance] : dst[done - distance];
    }
    return 0;
}
/* Use the active reader allocator. Anchors need just one allocation. */
static uint8_t* load_edits(const struct plan* source, void* f, const struct link_block* link,
                           unsigned bytes) {
    unsigned offset = link->offset;
    if (!bytes || bytes > 65535 || !link->length || link->length > 65535 || link->packed > 65535 ||
        link->base < source->pool_start || link->base > GUEST_LIMIT - link->length ||
        offset < source->pool_start || offset > GUEST_LIMIT - link->packed)
        return 0;
    uint8_t* base = pn_malloc(link->length);
    uint8_t* data = 0;
    uint8_t* input = 0;
    int ok = 0;
    if (!base || pn_fseek(f, link->base, 0) || pn_fread(base, 1, link->length, f) != link->length)
        goto done;
    if (!link->packed) {
        ok = link->length == bytes;
        data = base;
        base = 0;
    } else {
        input = pn_malloc(link->packed);
        data = pn_malloc(bytes);
        ok = input && data && !pn_fseek(f, offset, 0) &&
             pn_fread(input, 1, link->packed, f) == link->packed &&
             expand_edits(input, link->packed, base, link->length, data, bytes);
    }
done:
    if (base)
        pn_free(base);
    if (input)
        pn_free(input);
    if (!ok) {
        if (data)
            pn_free(data);
        return 0;
    }
    return data;
}
static int append(struct sink* s, const char* name, unsigned off, unsigned bytes) {
    void* f = pn_fopen(name, "rb");
    if (!f)
        return 0;
    int ok = copy_span(s, f, off, bytes);
    return !pn_fclose(f) && ok;
}
/* Shared compressed code is read straight into its final staging position.
 * Only the selected guest's block header and literal fixups are private. */
struct spans {
    uint32_t prefix, suffix, packed;
};
static int read_parts(const char* path, const struct plan* source, struct sink s) {
    const struct part g = source->g, h = source->h;
    void* file = pn_fopen(source->guest, "rb");
    if (!file)
        return -51;
    int rc = -51;
    struct spans spans;
    struct link_block link;
    uint8_t* edits = 0;
    if (!copy_span(&s, file, g.off, 128) ||
        pn_fread(&spans, 1, sizeof(spans), file) != sizeof(spans))
        goto end;
    unsigned n = 128;
    uint8_t* header = s.map(s.owner, 0, &n);
    if (!header || n < 128)
        goto end;
    uint32_t checksum;
    if (pn_fread(&link, 1, sizeof(link), file) != sizeof(link) ||
        pn_fread(&checksum, 1, 4, file) != 4)
        goto end;
    uint32_t crc = pncp_crc32_extend(source->checksum, header, 128);
    crc = pncp_crc32_extend(crc, &spans, sizeof(spans));
    crc = pncp_crc32_extend(crc, &link, sizeof(link));
    if (crc != checksum)
        goto end;
    uint32_t expected;
    memcpy(&expected, header + 36, sizeof(expected));
    unsigned tail = g.n - 128 - g.prefix;
    unsigned lead = spans.packed ? 12 : 0;
    if (spans.prefix < source->pool_start || spans.prefix >= GUEST_LIMIT ||
        spans.suffix < source->pool_start || spans.suffix >= GUEST_LIMIT || tail < lead ||
        spans.packed > tail - lead || g.prefix > GUEST_LIMIT - spans.prefix ||
        spans.packed > GUEST_LIMIT - spans.suffix)
        goto end;
    edits = load_edits(source, file, &link, tail - spans.packed);
    if (!edits)
        goto end;
    if (!append(&s, path, 128,
                source->os.body + (source->profile.family == 1u ? source->os.inverse : 0u)) ||
        !copy_span(&s, file, spans.prefix, g.prefix) || !append(&s, source->host, h.off, h.n) ||
        !transfer(&s, 0, 0, lead, edits) || !copy_span(&s, file, spans.suffix, spans.packed) ||
        !transfer(&s, 0, 0, tail - lead - spans.packed, edits + lead) || s.done != s.size ||
        s.crc != expected)
        goto end;
    rc = 0;
end:
    if (edits)
        pn_free(edits);
    return pn_fclose(file) ? -51 : rc;
}
int pn_read_boot_scatter(struct pn_disk_progress* ui, void* owner,
                         uint8_t* (*map)(void*, unsigned, unsigned*), unsigned size) {
    struct plan p;
    if (!size || plan(ui->payload, ui, &p) != size)
        return -51;
    return read_parts(ui->payload, &p, (struct sink){ui, owner, map, size, 0, 0});
}
enum { VERIFY_CHUNK = 65536 };
static uint8_t* scratch(void* data, unsigned offset, unsigned* n) {
    (void)offset;
    if (*n > VERIFY_CHUNK)
        *n = VERIFY_CHUNK;
    return data;
}
/* Only on OS replacement. Verify all four incoming streams before
 * staging a disk, without allocating a second compressed image. */
int pn_check_boot(struct pn_disk_progress* ui, const char* path, uint8_t* data) {
    struct plan p;
    unsigned size = plan(path, ui, &p);
    if (!size)
        return -51;
    if (!data)
        return -51;
    return read_parts(path, &p, (struct sink){0, data, scratch, size, 0, 0});
}
static uint8_t* linear(void* owner, unsigned off, unsigned* n) {
    (void)n;
    return (uint8_t*)owner + off;
}
int pn_read_boot(struct pn_disk_progress* ui, uint8_t* dst, uint32_t size) {
    return pn_read_boot_scatter(ui, dst, linear, size);
}
