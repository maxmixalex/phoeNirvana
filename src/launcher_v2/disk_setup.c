/* SPDX-License-Identifier: MIT
 * Original-OS file operations only. An existing disk is never a write target.
 * The setup dictionary is outside the PNCZ stream and never enters guest RAM.
 */
#include "../boot_storage/pn_instance.h"
#include "../nest/pn_nest_maintenance.h"
#include "disk_family.h"
#include "disk_grow.h"
#include "pnsc_transaction.h"
extern uint32_t pncp_crc32_extend(uint32_t, const void*, uint32_t);
#include "Sha256.h"
#include "disk_setup.h"
#if PN_BASE_BYTES
#include "expected_image.h"
#endif
#include "pn_nest.h"
#include "pn_nest_setup_capacity31.h"
#include <stddef.h>
#include <string.h>

typedef void PN_FILE;
extern PN_FILE* pn_fopen(const char*, const char*);
extern uint32_t pn_fread(void*, uint32_t, uint32_t, PN_FILE*);
extern uint32_t pn_fwrite(const void*, uint32_t, uint32_t, PN_FILE*);
extern int pn_fclose(PN_FILE*), pn_ferror(PN_FILE*), pn_fseek(PN_FILE*, long, int);
extern int pn_mkdir(const char*, int), pn_rename(const char*, const char*);
extern int pn_rmdir(const char*), pn_unlink(const char*);
extern volatile int* pn_errno_addr(void);
extern void* pn_malloc(uint32_t);
extern void pn_free(void*);
extern int pnnest_disk_space31(const struct pnnest_handoff*, uint32_t);

#define WORK "/documents/phoe-DiskSetup"
#define PART WORK "/partial.tns"
#define CHUNK 32768u

/* Keep one menu, writer and copy-on-grow path. Only the immutable metadata
 * and the offset of the sector dictionary depend on the host. */
#ifdef PN_CX_BYTES
#define FAMILY(ui, name) ((ui)->cx ? pn_cx_##name : pn_##name)
#else
#define FAMILY(ui, name) pn_##name
#endif

static int stop(struct pn_disk_progress* ui, const char* msg) {
    ui->can_back = 0;
    const char* items[1];
    items[0] = "Exit";
    ui->menu(ui, "Disk Status", msg, items, 1);
    return -1;
}
static unsigned capacity(int slot) {
    return (slot + 1) * 16u;
}
static unsigned disk_bytes(int slot) {
    return 22528u + (capacity(slot) << 20);
}
static void digits(char* s, int slot) {
    unsigned v = capacity(slot), t = 0;
    while (v >= 10) {
        v -= 10;
        t++;
    }
    s[0] = '0' + t;
    s[1] = '0' + v;
}
static int confirm(struct pn_disk_progress* ui, const char* title, const char* msg,
                   const char* action) {
    const char* items[2];
    items[0] = "Cancel";
    items[1] = action;
    return ui->menu(ui, title, msg, items, 2);
}
static int choose_size(struct pn_disk_progress* ui, int current_slot, const char* detail) {
    int first = current_slot + 1;
    if (first >= (int)PN_DISK_COUNT)
        return -1;
    char sizes[PN_DISK_COUNT][8];
    const char* items[PN_DISK_COUNT];
    unsigned count = PN_DISK_COUNT - first;
    for (unsigned i = 0; i < count; i++) {
        memcpy(sizes[i], "00 MiB", 7);
        digits(sizes[i], first + i);
        items[i] = sizes[i];
    }
    int create = current_slot < 0;
    for (;;) {
        int n = ui->menu(ui, create ? "Create Disk" : "Expand Disk",
                         create ? "Choose a size" : "Choose a larger size", items, count);
        if (n < 0 || (unsigned)n > count)
            return -2;
        if (!n)
            return -1;
        int slot = first + n - 1;
        char label[] = "Create 00 MiB disk";
        char grow[] = "Grow to 00 MiB";
        digits(label + 7, slot);
        digits(grow + 8, slot);
        int action = confirm(ui, create ? "Create Disk" : "Expand Disk",
                             create ? detail : "Keep the old disk as backup.pnsc.tns?",
                             create ? label : grow);
        if (action < 0)
            return -2;
        if (action == 2)
            return slot;
    }
}
static int equal(const uint8_t* a, const uint8_t* b, unsigned n) {
    while (n--)
        if (*a++ != *b++)
            return 0;
    return 1;
}
static int read_all(PN_FILE* f, void* data, unsigned bytes) {
    return pn_fread(data, 1, bytes, f) == bytes && !pn_ferror(f);
}
static int at_end(PN_FILE* f) {
    uint8_t extra;
    return !pn_fread(&extra, 1, 1, f) && !pn_ferror(f);
}
static int exact_length(PN_FILE* f, unsigned bytes) {
    uint8_t last;
    return !pn_fseek(f, bytes - 1, 0) && read_all(f, &last, 1) && at_end(f);
}
#ifdef PN_CX_BYTES
_Static_assert(PN_CM_BYTES + PN_CX_BYTES == PN_BASE_BYTES &&
                   PN_BASE_BYTES + PN_CM_PAGES + PN_CX_PAGES == PN_SETUP_BYTES,
               "payload layout");
/* CM PNCZ, CX PNL4, optional CM pages then CX pages. Return the host's page
 * offset, or zero on failure. The CM boot path may skip both dictionaries,
 * but creation on either platform requires a complete payload. */
static unsigned page_offset(PN_FILE* f, unsigned base, int cx, int allow_slim) {
    uint8_t marker[8];
    if (pn_fseek(f, base, 0) || !read_all(f, marker, sizeof(marker)))
        return 0;
    /* A legacy CM setup places its first PNSC header directly after PNCZ.
     * Never mistake a PNL4 stream truncated to the old size for that file. */
    if (!cx && equal(marker, (const uint8_t*)"PNSTX03", 8))
        return exact_length(f, base + PN_CM_PAGES) ? base : 0;
    const uint8_t pnl4[8] = {'P', 'N', 'L', '4', 0, 0, 0x70, 1};
    if (base != PN_CM_BYTES || !equal(marker, pnl4, sizeof(marker)))
        return 0;
    if (allow_slim) {
        uint8_t last;
        if (pn_fseek(f, PN_BASE_BYTES - 1, 0) || !read_all(f, &last, 1))
            return 0;
        if (at_end(f))
            return PN_BASE_BYTES;
        if (pn_ferror(f))
            return 0;
    }
    if (!exact_length(f, PN_SETUP_BYTES))
        return 0;
    return PN_BASE_BYTES + (cx ? PN_CM_PAGES : 0);
}
#endif
int pn_disk_tail(PN_FILE* f, unsigned base) {
#ifdef PN_CX_BYTES
    if (base != PN_BASE_BYTES)
        return page_offset(f, base, 0, 1) != 0;
#endif
    return exact_length(f, base + (PN_SETUP_BYTES - PN_BASE_BYTES));
}
static int expand(PN_FILE* input, PN_FILE* output, unsigned base, int slot, uint8_t* buf,
                  struct pn_disk_progress* ui) {
    /* Dictionary runs are often only one sector. Pack them into the existing
     * buffer and reuse a full constant block until another run changes it. */
    unsigned written = 0, used = 0, next = 0, solid = 2;
    const uint16_t* first = FAMILY(ui, first);
    for (unsigned run = first[slot]; run < first[slot + 1]; run++) {
        unsigned index = FAMILY(ui, runs)[run].index, left = FAMILY(ui, runs)[run].count * 2048u;
        if (index >= 2) {
            if (next != index && pn_fseek(input, base + 2048u * (index - 2), 0))
                return 0;
            next = index + FAMILY(ui, runs)[run].count;
        }
        while (left) {
            unsigned n = left > CHUNK - used ? CHUNK - used : left;
            if (index >= 2) {
                if (!read_all(input, buf + used, n))
                    return 0;
                solid = 2;
            } else if (solid != index) {
                memset(buf + used, index ? 255 : 0, n);
                solid = n == CHUNK ? index : 2;
            }
            left -= n;
            used += n;
            if (used == CHUNK || (!left && run + 1 == first[slot + 1])) {
                if (pn_fwrite(buf, 1, used, output) != used || pn_ferror(output))
                    return 0;
                written += used;
                used = 0;
                ui->draw(ui, 1, written);
            }
        }
    }
    return written == disk_bytes(slot);
}
/* One check of the closed, staged file on creation only. */
static int ready(int slot, uint8_t* buf, uint32_t bytes, struct pn_disk_progress* ui) {
    unsigned total = bytes;
    PN_FILE* f = pn_fopen(PART, "rb");
    if (!f)
        return 0;
    CSha256 state;
    uint8_t hash[32];
    Sha256_Init(&state);
    while (bytes) {
        unsigned n = bytes > CHUNK ? CHUNK : bytes;
        if (!read_all(f, buf, n))
            break;
        Sha256_Update(&state, buf, n);
        bytes -= n;
        ui->draw(ui, 2, total - bytes);
    }
    int ok = !bytes && at_end(f);
    if (pn_fclose(f) || !ok)
        return 0;
    Sha256_Final(&state, hash);
    return equal(hash, FAMILY(ui, disk_hash)[slot], 32);
}
static PN_FILE* current(const char* path, int* missing) {
    volatile int* err = pn_errno_addr();
    *err = 0;
    PN_FILE* file = pn_fopen(path, "rb");
    *missing = !file && *err == 2;
    return file;
}
static int create(const char* path, int slot, uint32_t bytes, uint8_t* buf,
                  struct pn_disk_progress* ui) {
    PN_FILE* input = pn_fopen(path, "rb");
    /* A standalone page dictionary has no PNCZ prefix. Both forms use the
     * same full-file length and closed-disk digest checks. */
    int ok = input != 0;
#ifdef PN_CX_BYTES
    unsigned base = PN_CM_BYTES;
#else
    unsigned base = PN_BASE_BYTES;
#endif
#if PN_BASE_BYTES
    ok = ok && read_all(input, buf, 128);
    if (ok && !equal(buf, pn_expected_header, 128)) {
#ifdef PN_OTHER_BASE
        if (equal(buf, pn_other_header, 128))
            base = PN_OTHER_BASE;
        else
#endif
            ok = 0;
    }
#endif
#ifdef PN_CX_BYTES
    ok = ok && (base = page_offset(input, base, ui->cx, 0)) != 0;
#else
    ok = ok && pn_disk_tail(input, base);
#endif
    if (!ok) {
        if (input)
            pn_fclose(input);
#if PN_BASE_BYTES
        return stop(ui, "Choose a matching full payload first.");
#else
        return stop(ui, "Check the disk setup file.");
#endif
    }
    /* mkdir is our ownership boundary. Never reuse a partial file after a reset.
     */
    if (pn_mkdir(WORK, 0700)) {
        pn_fclose(input);
        return stop(ui, "Check phoe-DiskSetup in Documents.");
    }
    ui->buffer = buf;
    ui->growing = 0;
    ui->size = CHUNK;
    ui->mib = 16u * (slot + 1);
    ui->draw(ui, 0, 0);
    PN_FILE* out = pn_fopen(PART, "wb");
    ok = out && expand(input, out, base, slot, buf, ui);
    if (out && pn_fclose(out))
        ok = 0;
    if (pn_fclose(input))
        ok = 0;
    if (ok)
        ok = ready(slot, buf, bytes, ui);
    ui->draw(ui, 3, 0);
    if (ok) {
        int missing;
        PN_FILE* existing = current(ui->live, &missing);
        if (existing)
            pn_fclose(existing);
        /* Stock REL rename rejects an existing destination. */
        if (missing && !pn_rename(PART, ui->live)) {
            pn_rmdir(WORK);
            return slot;
        }
    }
    if (out)
        pn_unlink(PART);
    pn_rmdir(WORK);
    return stop(ui, "Disk creation failed. Check storage and the payload.");
}
static int absent(const char* path) {
    int missing;
    PN_FILE* f = current(path, &missing);
    if (f)
        pn_fclose(f);
    return missing;
}
static int identify(const struct pn_disk_progress* ui, uint8_t* buf, int full) {
    const uint8_t (*ids)[32] = FAMILY(ui, disk_id);
    int missing;
    PN_FILE* f = current(ui->live, &missing);
    if (!f)
        return missing ? -1 : -2;
    int slot = -2;
    /* The capacity is shared by different guest families. Match the UUID
     * in the same read, before offering Start system or Grow disk. */
    if (read_all(f, buf, full ? 2048 : 48)) {
        for (int i = 0; i < (int)PN_DISK_COUNT; i++) {
            if (!equal(buf + 20, ids[i] + 16, 4))
                continue;
            if (!equal(buf + 32, ids[i], 16)) {
                slot = -3;
                break;
            }
            if (full) {
                struct pnst_identity id;
                if (pnst_validate_header(buf, 2048, disk_bytes(i), ids[i], capacity(i) * 512,
                                         &id) ||
                    pn_fseek(f, disk_bytes(i) - 1, 0) || !read_all(f, buf, 1) || !at_end(f))
                    break;
            }
            slot = i;
            break;
        }
    }
    return pn_fclose(f) ? -2 : slot;
}
struct transfer {
    PN_FILE *in, *out;
    unsigned bytes, crc, next_sector;
    struct pn_disk_progress* ui;
};
static int read_at(void* owner, uint32_t at, uint32_t n, uint8_t* data) {
    struct transfer* t = owner;
    if (at != t->next_sector && pn_fseek(t->in, at * 2048u, 0))
        return 0;
    if (!read_all(t->in, data, n * 2048u))
        return 0;
    t->next_sector = at + n;
    return 1;
}
static int append(void* owner, const uint8_t* data, uint32_t n) {
    struct transfer* t = owner;
    unsigned bytes = n * 2048u;
    if (pn_fwrite(data, 1, bytes, t->out) != bytes || pn_ferror(t->out))
        return 0;
    t->crc = pncp_crc32_extend(t->crc, data, bytes);
    t->bytes += bytes;
    t->ui->draw(t->ui, 1, t->bytes);
    return 1;
}
static int check_copy(struct transfer* t, uint8_t* buf) {
    PN_FILE* f = pn_fopen(PART, "rb");
    if (!f)
        return 0;
    unsigned crc = 0, done = 0;
    while (done < t->bytes) {
        unsigned n = t->bytes - done;
        if (n > CHUNK)
            n = CHUNK;
        if (!read_all(f, buf, n))
            break;
        crc = pncp_crc32_extend(crc, buf, n);
        done += n;
        t->ui->draw(t->ui, 2, done);
    }
    int ok = done == t->bytes && crc == t->crc && at_end(f);
    return !pn_fclose(f) && ok;
}
static int resize_disk(int src, int dst, const char* backup, const char* live,
                       struct pn_disk_progress* ui) {
    uint8_t* buf = pn_malloc(65536);
    if (!buf)
        return 0;
    if (pn_mkdir(WORK, 0700)) {
        pn_free(buf);
        return 0;
    }
    ui->buffer = buf;
    ui->size = 65536;
    ui->growing = 1;
    ui->mib = capacity(dst);
    ui->draw(ui, 0, 0);
    struct transfer t = {0};
    t.ui = ui;
    struct pn_copy_io io;
    io.owner = &t;
    io.read = read_at;
    io.append = append;
    t.in = pn_fopen(ui->live, "rb");
    if (t.in)
        t.out = pn_fopen(PART, "wb");
    const uint8_t (*ids)[32] = FAMILY(ui, disk_id);
    int ok = t.out && pn_grow(&io, buf, ids[src], ids[dst]) && t.bytes == disk_bytes(dst);
    if (t.out && pn_fclose(t.out))
        ok = 0;
    if (t.in && pn_fclose(t.in))
        ok = 0;
    if (ok)
        ok = check_copy(&t, buf);
    ui->draw(ui, 3, 0);
    pn_free(buf);
    if (ok && absent(backup) && !pn_rename(ui->live, backup)) {
        if (!pn_rename(PART, live)) {
            pn_rmdir(WORK);
            return 1;
        }
        if (pn_rename(backup, ui->live))
            return -1;
    }
    if (t.out)
        pn_unlink(PART);
    pn_rmdir(WORK);
    return 0;
}
#ifdef PN_UNIFIED
#include "pn_unified.h"
extern __attribute__((visibility("hidden"))) int cx_pnnest_rel31_scan(const char*,
                                                                      pnnest_rel31_visit, void*);
extern int cx_pnnest_disk_space31(const struct pnnest_handoff*, uint32_t);
#endif
static int disk_space(const struct pn_disk_progress* ui, const struct pnnest_handoff* host,
                      uint32_t bytes) {
#ifdef PN_UNIFIED
    if (ui->cx)
        return cx_pnnest_disk_space31(host, bytes);
#endif
    (void)ui;
    return pnnest_disk_space31(host, bytes);
}
static int native_scan(const char* path, pnnest_rel31_visit visit, void* owner) {
    return pnnest_rel31_scan(path, visit, owner);
}

typedef int (*scan_fn)(const char*, pnnest_rel31_visit, void*);
static scan_fn scanner(const struct pn_disk_progress* ui) {
#ifdef PN_UNIFIED
    if (ui->cx)
        return cx_pnnest_rel31_scan;
#endif
    (void)ui;
    return native_scan;
}
#define PREFS "boot.pnmi.tns"
#define BACKUP "backup.pnsc.tns"
#define HISTORY 8u
#define PAGE 5u
struct pairing {
    char disk[PN_DISK_FILE], payload[PN_DISK_FILE];
};
/* Two alternating snapshots. Only change the default when the selected image
 * has passed the launcher's checks, never on Create, browsing or Exit. */
struct note {
    uint8_t magic[8];
    uint32_t generation;
    char last[PN_DISK_FILE];
    struct pairing pairs[HISTORY];
    uint32_t crc;
};
_Static_assert(sizeof(struct note) == 696, "PNMI0001 record size");
struct listing {
    unsigned skip, count;
    int disk;
    char files[PAGE][PN_DISK_FILE];
    char labels[PAGE][PN_DISK_STEM + 1];
};
struct browser {
    struct listing page;
    struct note note;
    struct pn_disk_progress* ui;
    const struct pnnest_handoff* host;
    const char* source;
    uint8_t* scratch;
    char directory[128], native[128], prefs[128];
};
static unsigned length(const char* p) {
    unsigned n = 0;
    while (p[n])
        ++n;
    return n;
}
static void put(char* to, const char* from) {
    memcpy(to, from, length(from) + 1);
}
static int same(const char* a, const char* b) {
    while (*a && pn_ascii_fold((unsigned char)*a) == pn_ascii_fold((unsigned char)*b)) {
        a++;
        b++;
    }
    return !*a && !*b;
}
/* Never turn a transferred preferences file into an arbitrary host path. */
static unsigned filename(const char* name, int disk) {
    if (disk) {
        unsigned stem = pn_disk_stem(name);
        return stem && !same(name, BACKUP) ? stem : 0;
    }
    unsigned n = 0;
    while (n < PN_DISK_FILE && name[n])
        n++;
    return n > 9 && pn_stem_ok(name, n - 9) && same(name + n - 9, ".pncz.tns") ? n - 9 : 0;
}
static int beside(char out[128], const char* directory, const char* name) {
    unsigned n = length(directory);
    if (n + length(name) > 114)
        return 0;
    memcpy(out, directory, n);
    put(out + n, name);
    return 1;
}
/* REL takes an A:\ path. Stock stdio takes /documents. Capture both once from
 * the same native queue, retaining the slash only on the stdio directory. */
static int directory(struct browser* b) {
    const char* q = b->host->launcher_queue;
    unsigned n = 0;
    while (n < sizeof(b->native) && q[n])
        n++;
    if (n < 9 || n == sizeof(b->native) || q[n - 6] != '\\')
        return 0;
    memcpy(b->native, q, n - 6);
    b->native[n - 6] = 0;
    for (unsigned i = 2; i < n - 5; i++)
        b->directory[i - 2] = q[i] == '\\' ? '/' : q[i];
    b->directory[n - 7] = 0;
    return beside(b->prefs, b->directory, PREFS);
}
static const char* mapped(const struct note* r, const char* disk) {
    for (unsigned i = 0; i < HISTORY; i++)
        if (same(r->pairs[i].disk, disk))
            return r->pairs[i].payload;
    return 0;
}
static uint32_t checksum(const struct note* r) {
    return pncp_crc32_extend(0, r, offsetof(struct note, crc));
}
static int valid(const struct note* r) {
    if (!equal(r->magic, (const uint8_t*)"PNMI0001", 8) || !r->generation || r->crc != checksum(r))
        return 0;
    for (unsigned i = 0; i < HISTORY; i++) {
        const struct pairing* p = r->pairs + i;
        if ((p->disk[0] || p->payload[0]) && (!filename(p->disk, 1) || !filename(p->payload, 0)))
            return 0;
    }
    return !r->last[0] || (filename(r->last, 1) && mapped(r, r->last));
}
static int load(const char* path, struct note* r) {
    memset(r, 0, sizeof(*r));
    int missing;
    PN_FILE* f = current(path, &missing);
    if (!f)
        return missing;
    struct note next;
    for (unsigned i = 0; i < 2; i++) {
        if (!read_all(f, &next, sizeof(next)))
            break;
        if (valid(&next) && (!r->generation || (int32_t)(next.generation - r->generation) > 0))
            memcpy(r, &next, sizeof(next));
    }
    int ok = r->generation && !pn_ferror(f);
    return !pn_fclose(f) && ok;
}
/* Most recent association first. Preserve the current default even if many
 * disks have been removed and their previous associations outlive them. */
static int save(const char* path, struct note* r, const struct pairing* p, int start) {
    unsigned i = 0;
    while (i < HISTORY - 1 && !same(r->pairs[i].disk, p->disk))
        i++;
    if (!start && i == HISTORY - 1 && same(r->last, r->pairs[i].disk) && !same(r->last, p->disk))
        i--;
    while (i) {
        memcpy(r->pairs + i, r->pairs + i - 1, sizeof(*p));
        i--;
    }
    memcpy(r->pairs, p, sizeof(*p));
    if (start)
        put(r->last, p->disk);
    PN_FILE* f = pn_fopen(path, r->generation ? "r+b" : "wb");
    if (!f)
        return 0;
    unsigned off = (r->generation & 1u) * sizeof(*r);
    memcpy(r->magic, "PNMI0001", 8);
    if (!++r->generation)
        r->generation = 2;
    r->crc = checksum(r);
    int ok = (!off || !pn_fseek(f, off, 0)) && pn_fwrite(r, 1, sizeof(*r), f) == sizeof(*r) &&
             !pn_ferror(f);
    return !pn_fclose(f) && ok;
}
int pn_disk_remember(struct pn_disk_progress* ui) {
    if (!ui->remember)
        return 1;
    struct pairing p = {0};
    unsigned n = length(ui->live) - length(ui->disk_name);
    char path[128];
    if (n + sizeof(PREFS) > sizeof(path) || n >= length(ui->payload))
        return 0;
    memcpy(path, ui->live, n);
    put(path + n, PREFS);
    put(p.disk, ui->disk_name);
    put(p.payload, ui->payload + n);
    struct note* note = pn_malloc(sizeof(*note));
    if (!note)
        return 0;
    int ok = load(path, note) && save(path, note, &p, 1);
    pn_free(note);
    if (!ok)
        return 0;
    ui->remember = 0;
    return 1;
}
/* The native volume lock is held during callbacks. No nested file calls. */
static int visit(void* owner, const char* name, uint32_t kind, uint32_t bytes) {
    (void)bytes;
    struct listing* l = owner;
    unsigned stem = kind == 1 ? filename(name, l->disk) : 0;
    if (stem) {
        unsigned n = l->count++;
        if (n >= l->skip && n - l->skip < PAGE) {
            unsigned i = n - l->skip;
            put(l->files[i], name);
            memcpy(l->labels[i], name, stem);
            l->labels[i][stem] = 0;
        }
    }
    return 0;
}
static int notice(struct pn_disk_progress* ui, const char* msg) {
    const char* items[1];
    items[0] = "Back";
    return ui->menu(ui, "Disk Status", msg, items, 1) < 0 ? -1 : 0;
}
static int pick(struct browser* b, char* out, int disk) {
    struct listing* page = &b->page;
    page->disk = disk;
    page->skip = 0;
    struct pn_disk_progress* ui = b->ui;
    for (;;) {
        page->count = 0;
        if (scanner(b->ui)(b->native, visit, page))
            return notice(ui, "Could not list this folder.");
        if (page->count <= page->skip)
            return notice(ui,
                          disk ? "No disks in this folder." : "Copy a .pncz.tns file here first.");
        unsigned count = page->count - page->skip;
        const char* items[PAGE + 1];
        for (unsigned i = 0; i < count && i < PAGE; i++)
            items[i] = page->labels[i];
        items[PAGE] = "More...";
        int k = ui->menu(ui, disk ? "Select Disk" : "Select Payload",
                         disk ? "Virtual disks in this folder" : "System images in this folder",
                         items, count > PAGE ? PAGE + 1 : count);
        if (k < 0 || (!k && !page->skip))
            return k;
        if (!k)
            page->skip -= PAGE;
        else if (k == PAGE + 1)
            page->skip += PAGE;
        else {
            put(out, page->files[k - 1]);
            return 1;
        }
    }
}
static void describe(char* detail, const struct pairing* p, int slot) {
    char* line = detail;
    if (slot >= 0) {
        put(line, "00 MiB  ");
        digits(line, slot);
        line += 8;
    }
    put(line, p->disk);
    line += length(line) - 9;
    *line++ = '\n';
    put(line, "OS  ");
    put(line + 4, p->payload);
    line[4 + length(p->payload) - 9] = 0;
}
static int selected(struct browser* b, const struct pairing* p) {
    struct pn_disk_progress* ui = b->ui;
    if (!beside(ui->live, b->directory, p->disk) || !beside(ui->payload, b->directory, p->payload))
        return -2;
    put(ui->disk_name, p->disk);
    return identify(ui, b->scratch, 0);
}
static int available(const char* path) {
    PN_FILE* f = pn_fopen(path, "rb");
    return f && !pn_fclose(f);
}
static int create_disk(struct browser* b, struct pairing* selected_pair, int* slot) {
    struct pn_disk_progress* ui = b->ui;
    struct pairing p = {0};
    char stem[PN_DISK_STEM + 1] = {0};
    const char* prompt = "Use letters, numbers or a dash";
    for (;;) {
        ui->edit_name = stem;
        int action = ui->menu(ui, "Disk Name", prompt, 0, 0);
        ui->edit_name = 0;
        if (action <= 0)
            return action;
        put(p.disk, stem);
        put(p.disk + length(stem), ".pnsc.tns");
        if (!filename(p.disk, 1) || !beside(ui->live, b->directory, p.disk)) {
            prompt = "Choose a different or shorter name";
            continue;
        }
        if (!absent(ui->live)) {
            prompt = "Name in use. Choose another.";
            continue;
        }
        for (;;) {
            action = pick(b, p.payload, 0);
            if (action < 0)
                return -1;
            if (!action)
                break;
            if (!beside(ui->payload, b->directory, p.payload))
                return notice(ui, "Move files to a shorter path.");
            char detail[80];
            describe(detail, &p, -1);
            int dst = choose_size(ui, -1, detail);
            if (dst == -2)
                return -1;
            if (dst < 0)
                continue;
            if (disk_space(b->ui, b->host, disk_bytes(dst)))
                return notice(ui, "Check free space or choose a smaller disk.");
            uint8_t* buf = pn_malloc(CHUNK);
            if (!buf)
                return notice(ui, "Close documents and retry.");
            /* A standalone page dictionary is a build/test input. On a
             * paired launcher the selected PNCZ carries its own dictionary. */
            int result =
                create(PN_BASE_BYTES ? ui->payload : b->source, dst, disk_bytes(dst), buf, ui);
            pn_free(buf);
            if (result < 0)
                return -1;
            *slot = dst;
            memcpy(selected_pair, &p, sizeof(p));
            if (!save(b->prefs, &b->note, &p, 0)) {
                load(b->prefs, &b->note);
                return notice(ui, "Disk created. Could not save its pairing.");
            }
            return 1;
        }
    }
}
static int grow_disk(struct browser* b, int slot) {
    struct pn_disk_progress* ui = b->ui;
    int dst = choose_size(ui, slot, 0);
    if (dst < 0)
        return dst == -2 ? -1 : 0;
    char backup[128];
    if (!beside(backup, b->directory, BACKUP) || !absent(backup))
        return notice(ui, "Move backup.pnsc.tns aside first.");
    if (identify(ui, b->scratch, 1) != slot)
        return notice(ui, "Check disk file.");
    if (disk_space(b->ui, b->host, disk_bytes(dst)))
        return notice(ui, "Both disks will not fit. Use the PC tool.");
    struct pnnm_work* w = pn_malloc(sizeof(*w));
    if (!w)
        return notice(ui, "Close documents and retry.");
    int rc = pnnm_check(w, FAMILY(ui, disk_id)[slot], scanner(ui));
    pn_free(w);
    if (rc)
        return notice(ui, "Check pending Nest transfers before continuing.");
    int result = resize_disk(slot, dst, backup, ui->live, ui);
    if (result == 1)
        return stop(ui, "Disk expanded. Original saved as backup.pnsc.tns.");
    if (result < 0)
        return stop(ui, "Restore the original name of backup.pnsc.tns.");
    return stop(ui, "Could not expand. Original unchanged.");
}
static int change_disk(struct browser* b, struct pairing* p, int* slot) {
    struct pairing other = {0};
    for (;;) {
        int action = pick(b, other.disk, 1);
        if (action <= 0)
            return action;
        const char* payload = mapped(&b->note, other.disk);
        if (payload)
            put(other.payload, payload);
        int detected = selected(b, &other);
        if (detected < 0) {
            if (notice(b->ui, detected == -3 ? "Disk belongs to a different system."
                                             : "Cannot read this disk.") < 0)
                return -1;
            continue;
        }
        if (!payload || !available(b->ui->payload)) {
            action = pick(b, other.payload, 0);
            if (action < 0)
                return -1;
            if (!action)
                continue;
        }
        *slot = detected;
        memcpy(p, &other, sizeof(*p));
        return 1;
    }
}
int pn_disk_select(const char* source, uint8_t* scratch, const struct pnnest_handoff* host,
                   struct pn_disk_progress* ui) {
    /* The launcher lends 8192 bytes until payload input. Leave the first
     * sector for identify() and keep the directory state off the OS stack. */
    _Static_assert(sizeof(struct browser) <= 8192 - 2048, "launcher scratch budget");
    struct browser* b = (struct browser*)(scratch + 2048);
    memset(b, 0, sizeof(*b));
    b->ui = ui;
    b->host = host;
    b->source = source;
    b->scratch = scratch;
    ui->remember = 0;
    if (!directory(b))
        return stop(ui, "Move the launcher to a shorter path.");
    struct pairing p = {0};
    int slot = -1;
    int prefs_ok = load(b->prefs, &b->note);
    if (!prefs_ok) {
        ui->can_back = 1;
        if (notice(ui, "Check boot.pnmi.tns. Choices will not be saved.") < 0)
            return -1;
    } else if (b->note.last[0]) {
        /* Only a saved start supplies a default. A pair of sibling filenames
         * says nothing about which system the user chose for that disk. */
        put(p.disk, b->note.last);
        put(p.payload, mapped(&b->note, p.disk));
        slot = selected(b, &p);
        if (slot >= 0 && available(ui->payload)) {
            if (!ui->force_menu)
                return slot;
        } else if (slot >= 0) {
            ui->can_back = 1;
            if (notice(ui, "Payload missing. Select another payload.") < 0)
                return -1;
        }
    }
    ui->force_menu = 1;
    for (;;) {
        const char* items[6];
        unsigned n = 0;
        char detail[80];
        if (slot >= 0) {
            describe(detail, &p, slot);
            items[n++] = "Start system";
        } else
            put(detail, "Choose or create a virtual disk");
        unsigned choose = n;
        items[n++] = "Select disk";
        unsigned create_index = n;
        items[n++] = "Create disk";
        unsigned payload_index = n;
        if (slot >= 0)
            items[n++] = "Select payload";
        unsigned grow_index = n;
        if (slot >= 0 && slot + 1 < (int)PN_DISK_COUNT)
            items[n++] = "Grow disk";
        items[n++] = "Exit";
        ui->can_back = 0;
        int action = ui->menu(ui, "Boot Menu", detail, items, n);
        if (action < 0 || action == (int)n)
            return -1;
        if (!action)
            continue;
        ui->can_back = 1;
        unsigned index = action - 1;
        if (index == choose) {
            if (change_disk(b, &p, &slot) < 0)
                return -1;
        } else if (index == create_index) {
            if (!prefs_ok) {
                if (notice(ui, "Move boot.pnmi.tns aside and reopen.") < 0)
                    return -1;
            } else if (create_disk(b, &p, &slot) < 0)
                return -1;
        } else if (index == payload_index) {
            if (pick(b, p.payload, 0) < 0)
                return -1;
        } else {
            if (selected(b, &p) != slot) {
                slot = -1;
                if (notice(ui, "Check the selected disk.") < 0)
                    return -1;
                continue;
            }
            if (index == grow_index) {
                if (grow_disk(b, slot) < 0)
                    return -1;
                continue;
            }
            const char* saved = mapped(&b->note, p.disk);
            ui->remember =
                prefs_ok && (!saved || !same(saved, p.payload) || !same(b->note.last, p.disk));
            return slot;
        }
    }
}
