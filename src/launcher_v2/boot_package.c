/* SPDX-License-Identifier: MIT
 * Only the two small directories and the OS header are read during discovery.
 * The input streams are gathered in their decode order before host detach. */
#include "boot_package.h"
#include "pn_unified.h"
#include "../../legacy/CM24/source/boot/include/pn_platform_identity.h"
#include "pn_compressed.h"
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
_Static_assert(PN_RUNTIME_SLOTS == 3 * PAGE_SLOTS, "PNGUES06 directory");
#define GUEST_TAG "PNGUES05"
#define LARGE_GUEST_TAG "PNGUES06"
#define COMPACT_TAG "PNGUES08"
#define MODULE_TAG "PNADPT1"
struct link_block {
    uint32_t base, length, offset, packed;
};
enum { RECORD_BYTES = 4 + 64, MODULE_ROW = RECORD_BYTES + 128 + 12 + sizeof(struct link_block) };
_Static_assert(sizeof(struct pn_runtime_profile) == 64, "Guest profile");
struct plan {
    struct pn_runtime_profile profile;
    struct os os;
    char guest[128], host[128], module[128];
    struct part g, h;
    uint32_t checksum, directory_bytes, compact, sparse, edits_start;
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
/* Resolve only the release part of a label, never a path from an image. */
enum {

    MODULE_LIMIT = 512u * 1024u,
    POOL_START = 16 + PN_RUNTIME_SLOTS * (sizeof(struct part) + RECORD_BYTES)
};
static int module_path(char* out, const char* path, const char* label) {
    unsigned root = 0;
    for (unsigned i = 0; path[i]; ++i)
        if (path[i] == '/')
            root = i + 1;
    if (root < 3 || root > 128)
        return 0;
    root -= 3; /* os/ */
    unsigned n = 0, dots = 0, digits = 0, stem = 0;
    for (; n < 26 && label[n] != ' '; n++) {
        if (label[n] >= '0' && label[n] <= '9')
            digits++;
        else if (label[n] == '.' && digits) {
            if (++dots == 2)
                stem = n;
            digits = 0;
        } else
            return 0;
    }
    if (!digits || dots != 3 || n == 26 ||
        root + sizeof("runtime/guests/") - 1 + stem + sizeof(".pnrt.tns") > 128)
        return 0;
    memcpy(out, path, root);
    memcpy(out + root, "runtime/guests/", sizeof("runtime/guests/") - 1);
    root += sizeof("runtime/guests/") - 1;
    memcpy(out + root, label, stem);
    memcpy(out + root + stem, ".pnrt.tns", sizeof(".pnrt.tns"));
    return 1;
}
static int select_module(const char* path, uint32_t key, const struct pn_runtime_profile* profile,
                         struct plan* p) {
    char name[128] = {0};
    uint8_t tag[8];
    struct part local[9], *parts = 0;
    if (!module_path(name, path, profile->label))
        return 0;
    void* f = pn_fopen(name, "rb");
    if (!f)
        return 0;
    unsigned count = 0;
    if (pn_fread(tag, 1, 8, f) != 8 || !tag[7] || tag[7] > PN_RUNTIME_SLOTS)
        goto done;
    for (unsigned i = 0; i < 7; ++i)
        if (tag[i] != (uint8_t)MODULE_TAG[i])
            goto done;
    unsigned bytes = tag[7] * sizeof(*parts);
    parts = bytes + 8 <= sizeof(local) ? local : pn_malloc(bytes + 8);
    if (!parts || pn_fread(parts, 1, bytes + 8, f) != bytes + 8)
        goto done;
    uint32_t trailer[2];
    memcpy(trailer, parts + tag[7], 8);
    if (trailer[0] != CATALOG_MODE ||
        trailer[1] != pncp_crc32_extend(pncp_crc32_extend(0, tag, 8), parts, bytes + 4))
        goto done;
    for (unsigned i = 0; i < tag[7]; i++) {
        struct part item = parts[i];
        if (item.id != key)
            continue;
        struct {
            uint32_t crc;
            struct pn_runtime_profile profile;
        } row;
        if (item.off != 16 + bytes + i * MODULE_ROW + sizeof(row) || item.n <= 128 ||
            item.n >= 8u << 20 || !item.prefix || item.prefix >= item.n - 128 ||
            pn_fseek(f, item.off - sizeof(row), 0) ||
            pn_fread(&row, 1, sizeof(row), f) != sizeof(row)) {
            count = 0;
            break;
        }
        if (row.profile.family != profile->family)
            continue;
        unsigned j = 0;
        while (j < sizeof(*profile) &&
               ((const uint8_t*)profile)[j] == ((const uint8_t*)&row.profile)[j])
            ++j;
        if (j != sizeof(*profile))
            continue;
        if (p) {
            p->g = item;
            p->edits_start = 16 + bytes + tag[7] * MODULE_ROW;
            p->checksum = row.crc;
            memcpy(p->module, name, sizeof(name));
        }
        count++;
    }
done:
    if (parts && parts != local)
        pn_free(parts);
    return !pn_fclose(f) && count == 1;
}
/* The roster keeps system names available even when the source PNOS
 * has been parked elsewhere. Read only modules for locally installed OSes. */
static int discover(void* f, struct index* page, const struct pn_disk_progress* ui,
                    struct pn_os_catalog* catalog, unsigned rows, unsigned* count) {
    uint8_t* bytes = (uint8_t*)page;
    *count = 0;
    for (unsigned i = 0; i < rows;) {
        unsigned n = rows - i;
        if (n > sizeof(*page) / RECORD_BYTES)
            n = sizeof(*page) / RECORD_BYTES;
        if (pn_fread(bytes, 1, n * RECORD_BYTES, f) != n * RECORD_BYTES)
            return 0;
        for (unsigned j = 0; j < n; ++j, ++i) {
            unsigned id = catalog->ids[i];
            struct pn_runtime_profile* profile = &catalog->profiles[*count];
            uint32_t checksum;
            memcpy(&checksum, bytes + j * RECORD_BYTES, 4);
            memcpy(profile, bytes + j * RECORD_BYTES + 4, sizeof(*profile));
            if (pncp_crc32_extend(pncp_crc32_extend(0, &id, 4), profile, sizeof(*profile)) !=
                checksum)
                return 0;
            if (compatible(ui, profile->family, id) && profile->label[0] && !profile->label[27])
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
    if (!read_at(p->host, 0, &index, HOST_BYTES) || !same8(index.magic, "PNHOST02") ||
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
    unsigned slots = PAGE_SLOTS;
    p->compact = ok && same8(index.magic, COMPACT_TAG);
    if (catalog)
        catalog->modular = p->compact;
    if (p->compact || (ok && same8(index.magic, LARGE_GUEST_TAG)))
        slots = PN_RUNTIME_SLOTS;
    else if (ok && !same8(index.magic, GUEST_TAG)) {
        if (catalog)
            catalog->issue = PN_CATALOG_MISMATCH;
        ok = 0;
    }
    p->directory_bytes = 16 + slots * sizeof(struct part);
    uint32_t crc = ok ? pncp_crc32_extend(0, index.magic, 8) : 0;
    unsigned count = 0;
    int unreadable = 0;
    for (unsigned i = 0; ok && i < slots; i++) {
        if (!(i % PAGE_SLOTS)) {
            int last = i + PAGE_SLOTS == slots;
            unsigned bytes = sizeof(index.parts) + (last ? 8 : 0);
            if ((i && !(catalog && p->compact) && pn_fseek(f, 8 + i * sizeof(struct part), 0)) ||
                pn_fread((uint8_t*)&index + 8, 1, bytes, f) != bytes) {
                ok = 0;
                break;
            }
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
        if (catalog && p->compact) {
            if (!g->id)
                continue;
            if (!valid(g) || g->n <= 128 || !g->prefix || g->prefix >= g->n - 128 ||
                g->off != p->directory_bytes + count * RECORD_BYTES + sizeof(row)) {
                ok = 0;
                break;
            }
            catalog->ids[count++] = g->id;
            continue;
        }
        if (!valid(g) || (!catalog && g->id != p->os.id) || g->n <= 128 || !g->prefix ||
            g->prefix >= g->n - 128 || g->off < p->directory_bytes + sizeof(row))
            continue;
        if (pn_fseek(f, g->off - sizeof(row), 0) ||
            pn_fread(&row, 1, sizeof(row), f) != sizeof(row)) {
            unreadable = 1;
            continue;
        }
        const struct pn_runtime_profile* profile = &row.profile;
        if (!compatible(ui, profile->family, g->id) || !profile->label[0] || profile->label[27])
            continue;
        if (catalog) {
            catalog->profiles[count] = *profile;
            catalog->ids[count] = g->id;
        } else {
            if (!matches(profile, &p->os) ||
                (p->compact && row.checksum != pncp_crc32_extend(pncp_crc32_extend(0, &g->id, 4),
                                                                 profile, sizeof(*profile))))
                continue;
            p->profile = *profile;
            p->g = *g;
            p->checksum = row.checksum;
        }
        count++;
    }
    if (ok && catalog && p->compact) {
        ok = discover(f, &index, ui, catalog, count, &count);
    }
    if (pn_fclose(f) || !ok)
        return 0;
    if (!catalog)
        return count == 1;
    catalog->count = count;
    catalog->issue = unreadable ? PN_CATALOG_GUEST : PN_CATALOG_OK;
    return count != 0;
}
int pn_catalog_read(struct pn_os_catalog* catalog, const char* dir,
                    const struct pn_disk_progress* ui) {
    struct plan plan;
    unsigned n = 0;
    while (dir[n])
        n++;
    memset(catalog->missing, 0, sizeof(catalog->missing));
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
    if (catalog->modular && !select_module(path, os.id, selected, 0)) {
        unsigned slot = (unsigned)(selected - catalog->profiles);
        catalog->missing[slot / 32] |= 1u << (slot % 32);
        return 0;
    }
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
    if (p->compact && !select_module(path, p->os.id, &p->profile, p))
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
/* Allocate only while the stock heap is live. Anchors use a single
 * allocation. The scatter and verification paths share this reader. */
static uint8_t* load_edits(const struct plan* source, void* f, const struct link_block* link,
                           unsigned bytes) {
    unsigned offset = link->offset;
    if (!bytes || bytes > 65535 || !link->length || link->length > 65535 || link->packed > 65535 ||
        link->base < POOL_START || link->base > MODULE_LIMIT - link->length ||
        offset < source->edits_start || offset > MODULE_LIMIT - link->packed)
        return 0;
    void* links = pn_fopen(source->module, "rb");
    if (!links)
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
        ok = input && data && !pn_fseek(links, offset, 0) &&
             pn_fread(input, 1, link->packed, links) == link->packed &&
             expand_edits(input, link->packed, base, link->length, data, bytes);
    }
done:
    if (base)
        pn_free(base);
    if (input)
        pn_free(input);
    if (pn_fclose(links) || !ok) {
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
    void* file = pn_fopen(source->compact ? source->module : source->guest, "rb");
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
    uint32_t crc = pncp_crc32_extend(0, &g.id, sizeof(g.id));
    crc = pncp_crc32_extend(crc, &source->profile, sizeof(source->profile));
    crc = pncp_crc32_extend(crc, header, 128);
    crc = pncp_crc32_extend(crc, &spans, sizeof(spans));
    if (source->compact) {
        if (pn_fread(&link, 1, sizeof(link), file) != sizeof(link))
            goto end;
        crc = pncp_crc32_extend(crc, &link, sizeof(link));
    }
    if (crc != source->checksum)
        goto end;
    uint32_t expected;
    memcpy(&expected, header + 36, sizeof(expected));
    unsigned local = g.off + 128 + sizeof(spans), tail = g.n - 128 - g.prefix;
    unsigned lead = spans.packed ? 12 : 0;
    if (spans.prefix < source->directory_bytes || spans.prefix >= 16u << 20 ||
        spans.suffix < source->directory_bytes || spans.suffix >= 16u << 20 || tail < lead ||
        spans.packed > tail - lead)
        goto end;
    if (source->compact) {
        if (spans.prefix < POOL_START || spans.suffix < POOL_START ||
            g.prefix > MODULE_LIMIT - spans.prefix || spans.prefix > MODULE_LIMIT ||
            spans.suffix > MODULE_LIMIT || spans.packed > MODULE_LIMIT - spans.suffix)
            goto end;
        if (pn_fclose(file))
            return -51;
        file = pn_fopen(source->guest, "rb");
        if (!file)
            return -51;
        edits = load_edits(source, file, &link, tail - spans.packed);
        if (!edits)
            goto end;
    }
    if (!append(&s, path, 128,
                source->os.body + (source->profile.family == 1u ? source->os.inverse : 0u)) ||
        !copy_span(&s, file, spans.prefix, g.prefix) || !append(&s, source->host, h.off, h.n) ||
        !transfer(&s, file, local, lead, edits) ||
        !copy_span(&s, file, spans.suffix, spans.packed) ||
        !transfer(&s, file, local + lead, tail - lead - spans.packed, edits ? edits + lead : 0) ||
        s.done != s.size || s.crc != expected)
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
