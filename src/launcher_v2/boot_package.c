/* SPDX-License-Identifier: MIT
 * Only the two small directories and the OS header are read during discovery.
 * The input streams are gathered in their decode order before host detach. */
#include "boot_package.h"
#include "pn_unified.h"
#include "../../legacy/CM24/source/boot/include/pn_platform_identity.h"
#include "pn_compressed.h"
#include <string.h>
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
struct index {
    char magic[8];
    struct part parts[PN_RUNTIME_SLOTS];
    uint32_t pad[2];
};
enum { HOST_SLOTS = 12, HOST_BYTES = 16 + HOST_SLOTS * sizeof(struct part) };
_Static_assert(sizeof(struct index) == 528, "Runtime directory");
#define GUEST_TAG "PNGUES04"
_Static_assert(sizeof(struct pn_runtime_profile) == 64, "Guest profile");
struct plan {
    struct pn_runtime_profile profile;
    struct os os;
    char guest[128], host[128];
    struct part g, h;
};
#ifdef PN_PAIRED_DECODE
#include "runtime_key.h"
#include "../../vendor/monocypher/monocypher-ed25519.h"
/* Only the chosen binding needs a signature check. Locations of shared
 * spans may change without invalidating previously signed bindings. */
static int authentic(void* file, const struct plan* source, const uint8_t* header) {
    struct {
        uint8_t tag[8], marker[8];
        uint32_t id;
        struct pn_runtime_profile profile;
        uint8_t header[128];
    } message;
    _Static_assert(sizeof(message) == 212, "PNRT binding");
    uint8_t signature[64];
    if (pn_fseek(file, source->g.off - 128, 0) || pn_fread(signature, 1, 64, file) != 64)
        return 0;
    memcpy(message.tag, GUEST_TAG, 8);
    memcpy(message.marker, pn_runtime_marker, 8);
    message.id = source->g.id;
    message.profile = source->profile;
    memcpy(message.header, header, 128);
    return crypto_ed25519_check(signature, pn_runtime_key, (const uint8_t*)&message,
                                sizeof(message)) == 0;
}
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
    return (edition == 0x1du || edition == 0x1eu) &&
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
    if (catalog)
        catalog->issue = PN_CATALOG_GUEST;
    void* f = pn_fopen(p->guest, "rb");
    if (!f)
        return 0;
    int ok = pn_fread(&index, 1, sizeof(index), f) == sizeof(index);
    if (ok && (!same8(index.magic, GUEST_TAG)
#ifdef PN_PAIRED_DECODE
               || !same8((const char*)index.pad, (const char*)pn_runtime_marker)
#endif
                   )) {
        if (catalog)
            catalog->issue = PN_CATALOG_MISMATCH;
        ok = 0;
    }
    unsigned count = 0;
    int unreadable = 0;
    for (unsigned i = 0; ok && i < PN_RUNTIME_SLOTS; i++) {
        const struct part* g = &index.parts[i];
        if (!valid(g) || (!catalog && g->id != p->os.id) || g->n <= 128 || !g->prefix ||
            g->prefix >= g->n - 128 || g->off < sizeof(index) + 128)
            continue;
        struct pn_runtime_profile row;
        if (pn_fseek(f, g->off - sizeof(row), 0) ||
            pn_fread(&row, 1, sizeof(row), f) != sizeof(row)) {
            unreadable = 1;
            continue;
        }
        const struct pn_runtime_profile* profile = &row;
        if (!compatible(ui, profile->family, g->id) || !profile->label[0] || profile->label[27])
            continue;
        if (catalog) {
            catalog->profiles[count] = *profile;
            catalog->ids[count] = g->id;
        } else {
            if (!matches(profile, &p->os))
                continue;
            p->profile = *profile;
            p->g = *g;
        }
        count++;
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
int pn_catalog_probe(const struct pn_os_catalog* catalog, const char* path,
                     struct pn_os_info* info) {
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
static int copy_span(struct sink* s, void* f, unsigned off, unsigned bytes) {
    if (!bytes)
        return 1;
    int ok = !pn_fseek(f, off, 0);
    while (ok && bytes) {
        unsigned n = bytes < 65536 ? bytes : 65536;
        uint8_t* next = s->map(s->owner, s->done, &n);
        if (!next || !n || n > bytes || n > s->size - s->done || pn_fread(next, 1, n, f) != n) {
            ok = 0;
            break;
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
    if (!copy_span(&s, file, g.off, 128) ||
        pn_fread(&spans, 1, sizeof(spans), file) != sizeof(spans))
        goto end;
    unsigned n = 128;
    uint8_t* header = s.map(s.owner, 0, &n);
    if (!header || n < 128)
        goto end;
#ifdef PN_PAIRED_DECODE
    if (!authentic(file, source, header))
        goto end;
#endif
    uint32_t expected;
    memcpy(&expected, header + 36, sizeof(expected));
    unsigned local = g.off + 128 + sizeof(spans), tail = g.n - 128 - g.prefix;
    unsigned lead = spans.packed ? 12 : 0;
    if (spans.prefix < sizeof(struct index) || spans.prefix >= 16u << 20 ||
        spans.suffix < sizeof(struct index) || spans.suffix >= 16u << 20 || tail < lead ||
        spans.packed > tail - lead)
        goto end;
    if (!append(&s, path, 128,
                source->os.body + (source->profile.family == 1u ? source->os.inverse : 0u)) ||
        !copy_span(&s, file, spans.prefix, g.prefix) || !append(&s, source->host, h.off, h.n) ||
        !copy_span(&s, file, local, lead) || !copy_span(&s, file, spans.suffix, spans.packed) ||
        !copy_span(&s, file, local + lead, tail - lead - spans.packed) || s.done != s.size ||
        s.crc != expected)
        goto end;
    rc = 0;
end:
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
