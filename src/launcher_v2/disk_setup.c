/* SPDX-License-Identifier: MIT
 * Boot records are directories. Enumeration is the only source of membership;
 * the small preference file never authorizes a path or registers a disk.
 */
#include "../boot_storage/pn_instance.h"
#include "../nest/pn_nest_maintenance.h"
#include "../stock_container/pn_sparse.h"
#include "disk_family.h"
#include "disk_grow.h"
#include "pnsc_transaction.h"
extern uint32_t pncp_crc32_extend(uint32_t, const void*, uint32_t);
#include "boot_package.h"
#include "../../legacy/CM24/source/boot/include/pn_platform_identity.h"
#include "disk_setup.h"
#include "pn_launcher_animation.h"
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

#define CHUNK 32768u
#ifdef PN_UNIFIED
#define FAMILY(ui, name) ((ui)->cx ? pn_cx_##name : pn_##name)
#else
#define FAMILY(ui, name) pn_##name
#endif

static int stop(struct pn_disk_progress* ui, const char* msg) {
    const char* items[1];
    items[0] = "Exit";
    ui->menu(ui, "Disk Status", msg, items, 1);
    return -1;
}
static unsigned capacity(int slot) {
    /* The generated geometry is shared by both hosts. Only the transport
     * identifier differs. Read sector count and container size from it. */
    uint32_t sectors;
    memcpy(&sectors, pn_disk_id[slot] + 16, sizeof(sectors));
    return sectors >> 9;
}
static unsigned disk_bytes(int slot) {
    uint32_t bytes;
    memcpy(&bytes, pn_disk_id[slot] + 20, sizeof(bytes));
    return bytes;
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
static PN_FILE* current(const char* path, int* missing) {
    volatile int* err = pn_errno_addr();
    *err = 0;
    PN_FILE* file = pn_fopen(path, "rb");
    *missing = !file && *err == 2;
    return file;
}
static int absent(const char* path) {
    int missing;
    PN_FILE* f = current(path, &missing);
    if (f)
        pn_fclose(f);
    return missing;
}
#ifdef PN_UNIFIED
#include "pn_unified.h"
#endif
static int native_scan(const char* path, pnnest_rel31_visit visit, void* owner) {
    return pnnest_rel31_scan(path, visit, owner);
}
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
struct pn_record {
    uint32_t os_id, id, slot, sparse, physical;
};
#include "boot_disk39.inc"

#ifdef PN_RESIDENT_SWITCH
#include "pn_switch.h"
#include "pn_switch_io.h"
static int switch_terminated(const char* path, unsigned size) {
    for (unsigned i = 0; i < size; ++i)
        if (!path[i])
            return 1;
    return 0;
}
/* This path is read-only. In particular, do not resume an interrupted
 * maintenance operation or delete a rollback copy on the active mount. */
int pn_switch_inspect(struct pn_disk_progress* ui, unsigned* slot) {
    struct pn_record r;
    int missing;
    if (!ui || !slot || !pn_switch_idle() || !ui->instance_id || !ui->os_id ||
        !switch_terminated(ui->live, sizeof(ui->live)) ||
        !switch_terminated(ui->payload, sizeof(ui->payload)) ||
        !bd_inspect(ui->live, ui->cx, &r, 1, &missing) || r.id != ui->instance_id ||
        r.os_id != ui->os_id || !pn_switch_probe(ui, r.sparse) || !pn_switch_idle())
        return 0;
    ui->sparse = r.sparse;
    *slot = r.slot;
    return 1;
}
#endif

/* A failed update can lose the new preference, never the list. */
struct preference {
    uint32_t tag, generation, last, delay, crc;
};
#define PNBR 0x52424e50u
#define NOTE_STRIDE 2048
static uint32_t checksum(const struct preference* p) {
    return pncp_crc32_extend(0, p, offsetof(struct preference, crc));
}
static int load_note(const char* path, struct preference* p) {
    memset(p, 0, sizeof(*p));
    p->delay = 5;
    int missing = 0;
    PN_FILE* f = current(path, &missing);
    if (!f)
        return missing;
    for (unsigned i = 0; i < 2; i++) {
        struct preference q;
        if (pn_fseek(f, i * NOTE_STRIDE, 0) || !read_all(f, &q, sizeof(q)))
            break;
        if (q.tag == PNBR && q.generation && q.delay <= 60 && q.crc == checksum(&q) &&
            (!p->generation || (int32_t)(q.generation - p->generation) > 0))
            *p = q;
    }
    int ok = !pn_ferror(f);
    return !pn_fclose(f) && ok;
}
static int save_note(const char* path, struct preference* state) {
    struct preference p = *state;
    unsigned at = (p.generation & 1) * NOTE_STRIDE;
    if (!++p.generation)
        p.generation = 2;
    p.tag = PNBR;
    p.crc = checksum(&p);
    PN_FILE* f = pn_fopen(path, p.generation == 1 ? "wb" : "r+b");
    if (!f)
        return 0;
    int ok;
    if (p.generation == 1) {
        /* No sparse seek past EOF on stock stdio. Reserve both sectors once. */
        uint8_t* slots = pn_malloc(NOTE_STRIDE * 2);
        ok = slots != 0;
        if (slots) {
            memset(slots, 0, NOTE_STRIDE * 2);
            memcpy(slots, &p, sizeof(p));
            ok = pn_fwrite(slots, 1, NOTE_STRIDE * 2, f) == NOTE_STRIDE * 2;
            pn_free(slots);
        }
    } else
        ok = (!at || !pn_fseek(f, at, 0)) && pn_fwrite(&p, 1, sizeof(p), f) == sizeof(p);
    ok = ok && !pn_ferror(f);
    if (pn_fclose(f) || !ok)
        return 0;
    *state = p;
    return 1;
}
int pn_disk_remember(struct pn_disk_progress* ui) {
    if (!ui->remember)
        return 1;
    struct preference p;
    if (!ui->instance_id || !load_note(ui->prefs, &p))
        return 0;
    if (p.last != ui->instance_id) {
        p.last = ui->instance_id;
        if (!save_note(ui->prefs, &p))
            return 0;
    }
    ui->remember = 0;
    return 1;
}

/* Bound transient menu data. No directory contents survive the host handoff. */
#define MAX_RECORDS 32u
#define MAX_OS PN_RUNTIME_SLOTS
#define NAME_LEN (PN_DISK_STEM + 1)
#define DISK_FILE "disk.pnvd.tns"
struct system_image {
    struct pn_os_info info;
    char file[128];
};
struct instance {
    struct pn_record disk;
    char name[NAME_LEN], label[60];
    unsigned os;
};
struct browser {
    struct pn_disk_progress* ui;
    const struct pnnest_handoff* host;
    struct preference note;
    char boot[128], os[128];
    struct system_image images[MAX_OS];
    /* Reuse these rows in Boot Manager, the selector and Settings. */
    _Static_assert(MAX_OS > MAX_RECORDS, "Need room for the Create row");
    const char* choices[MAX_OS];
    /* OS enumeration finishes before any disks are visited. */
    union {
        struct pn_os_catalog catalog;
        struct instance records[MAX_RECORDS];
    };
    unsigned count, systems, known, sparse;
    const char* skipped;
    char (*names)[96];
    enum pn_catalog_issue issue;
};
/* Keep Settings available, including About, even with a broken installation.
 * The catalog shares memory with records, so retain the reason separately. */
static const char* issue_text(const struct browser* b) {
    if (b->issue == PN_CATALOG_HOST)
        return "Check runtime/host.pnrt.tns";
    if (b->issue == PN_CATALOG_GUEST)
        return "Check runtime/guest.pnrt.tns";
    if (b->issue == PN_CATALOG_MISMATCH)
        return "Launcher and runtime do not match.";
    if (b->issue == PN_CATALOG_OS_DIR)
        return "Cannot read the os/ folder.";
    if (b->issue == PN_CATALOG_PATH)
        return "Move launcher.tns to a shorter path.";
    return "No supported OS in os/.";
}
static int join(char* out, unsigned limit, const char* dir, const char* child) {
    unsigned n = length(dir);
    if (!n || n + length(child) + 2 > limit)
        return 0;
    if (dir != out)
        memcpy(out, dir, n);
    out[n] = '/';
    put(out + n + 1, child);
    return 1;
}
static int roots(struct browser* b) {
    const char* q = b->host->launcher_queue;
    unsigned n = 0;
    while (n < 256 && q[n])
        ++n;
    if (n < 10 || n > 130 || q[0] != 'A' || q[1] != ':' || q[2] != '\\' ||
        !same(q + n - 6, "\\nest\\"))
        return 0;
    char base[128];
    for (unsigned i = 2; i < n - 6; ++i)
        base[i - 2] = q[i] == '\\' ? '/' : q[i];
    base[n - 8] = 0;
    return join(b->boot, 128, base, "boot") && join(b->os, 128, base, "os") &&
           join(b->ui->prefs, 128, b->boot, "state.pnbr.tns");
}
static int scan(const char* dir, pnnest_rel31_visit visitor, void* ctx) {
    unsigned n = length(dir);
    char path[256];
    if (n > 251 || dir[0] != '/')
        return 0;
    path[0] = 'A';
    path[1] = ':';
    for (unsigned i = 0; i <= n; i++)
        path[i + 2] = dir[i] == '/' ? '\\' : dir[i];
    return pnnest_rel31_scan(path, visitor, ctx) == 0;
}
static int before(const char* a, const char* b) {
    while (*a && *a == *b) {
        a++;
        b++;
    }
    return (unsigned char)*a < (unsigned char)*b;
}
static int safe_name(const char* s) {
    if (!*s || s[length(s) - 1] == '.' || s[length(s) - 1] == ' ')
        return 0;
    for (; *s; s++)
        if ((unsigned char)*s < 32 || *s == '/' || *s == '\\' || *s == ':' || *s == '*' ||
            *s == '?')
            return 0;
    return 1;
}
/* No filesystem calls under the native REL enumeration lock. */
struct listing {
    char (*names)[96];
    unsigned seen, skip, count;
    int disks;
};
static int collect(void* owner, const char* name, uint32_t kind, uint32_t bytes) {
    (void)bytes;
    struct listing* l = owner;
    unsigned n = length(name);
    if (l->disks) {
        if (kind != 2 || n > PN_DISK_STEM || !pn_stem_ok(name, n))
            return 0;
    } else if (kind != 1 || n <= 9 || n >= sizeof(l->names[0]) ||
               !same(name + n - 9, ".pnos.tns") || !safe_name(name))
        return 0;
    if (l->seen++ >= l->skip && l->count < 8192 / sizeof(*l->names))
        put(l->names[l->count++], name);
    return 0;
}
static unsigned find_os(struct browser* b, uint32_t id) {
    for (unsigned i = 0; i < b->systems; i++)
        if (b->images[i].info.os_id == id)
            return i;
    return b->systems;
}
static int discover(struct browser* b, int disks) {
    struct listing entries = {0};
    entries.disks = disks;
    entries.names = b->names;
    do {
        entries.seen = entries.count = 0;
        if (!scan(disks ? b->boot : b->os, collect, &entries))
            return 0;
        for (unsigned i = 0; i < entries.count; i++) {
            char path[128];
            const char* name = entries.names[i];
            if (!join(path, sizeof(path), disks ? b->boot : b->os, name))
                continue;
            if (disks) {
                struct pn_record r;
                if (!join(path, 123, path, DISK_FILE) ||
                    !bd_lookup(path, b->ui->cx, &r, 0, b->known != 0) || !r.id ||
                    r.slot >= PN_DISK_COUNT) {
                    if (!b->skipped)
                        b->skipped = "Check boot folders and disk files.";
                    continue;
                }
                unsigned os = find_os(b, r.os_id);
                while (os < b->known && b->images[os].info.os_id != r.os_id)
                    os++;
                if ((b->known || b->issue == PN_CATALOG_OK) && os >= b->known) {
                    b->skipped = "No matching guest for these disks.";
                    if (b->ui->product == PN_BOARD_CX && (r.os_id >> 24) == 0x1e)
                        b->skipped = "CAS disks need CX-debug here.";
                    continue;
                }
                if (b->count >= MAX_RECORDS)
                    return 0;
                unsigned k = b->count++;
                while (k && before(name, b->records[k - 1].name)) {
                    b->records[k] = b->records[k - 1];
                    k--;
                }
                struct instance* d = b->records + k;
                d->disk = r;
                d->os = os;
                put(d->name, name);
                put(d->label, name);
                put(d->label + length(name), " [");
                put(d->label + length(d->label),
                    b->known ? b->images[os].info.label : "Unavailable");
                put(d->label + length(d->label), "]");
            } else {
                struct pn_os_info info;
                if (!pn_catalog_probe(&b->catalog, path, &info) || !info.os_id || !info.label[0] ||
                    info.label[sizeof(info.label) - 1])
                    continue;
                unsigned k = find_os(b, info.os_id);
                if (k == MAX_OS)
                    return 0;
                struct system_image* s = b->images + k;
                if (k == b->systems)
                    b->systems++;
                else {
                    uint32_t old = s->info.resource_mask, now = info.resource_mask;
                    if (old != now && (old | now) == old)
                        continue;
                    if (old == now || (old | now) != now) {
                        if (info.resource_bytes < s->info.resource_bytes ||
                            (info.resource_bytes == s->info.resource_bytes &&
                             !before(path, s->file)))
                            continue;
                    }
                }
                s->info = info;
                put(s->file, path);
            }
        }
        entries.skip += entries.count;
    } while (entries.skip < entries.seen);
    return 1;
}
static int resolve(struct browser* b, const struct instance* d) {
    struct pn_disk_progress* ui = b->ui;
    if (!join(ui->live, sizeof(ui->live), b->boot, d->name) ||
        !join(ui->live, 126, ui->live, DISK_FILE))
        return 0;
    put(ui->payload, d->os < b->systems ? b->images[d->os].file : "");
    put(ui->disk_name, d->name);
    ui->instance_id = d->disk.id;
    ui->os_id = b->images[d->os].info.os_id;
    return 1;
}
/* Cold and resident entry points use the same boot list and selection
 * semantics. The caller supplies the available records and owns any follow-up
 * actions. */
static int boot_menu(struct pn_disk_progress* ui, const char* detail, const char* const* items,
                     unsigned count, const char* const* missing) {
    ui->mode = PN_MENU_BOOT;
    ui->missing_os = missing;
    int picked = ui->menu(ui, "Boot Manager", detail, items, count);
    ui->missing_os = 0;
    ui->mode = PN_MENU_LIST;
    ui->countdown = 0;
    return picked;
}
#ifdef PN_RESIDENT_SWITCH
/* Capture from the final sorted Boot Manager list. No second registry or
 * discovery pass, and no maintenance actions under a live mount. */
static void snapshot_choices(const struct browser* b, struct pn_switch_choices* list) {
    _Static_assert(PN_SWITCH_ROWS == MAX_RECORDS, "shared record limit");
    memset(list, 0, sizeof(*list));
    list->product = b->ui->product;
    put(list->boot, b->boot);
    for (unsigned i = 0; i < b->count; i++) {
        const struct instance* d = b->records + i;
        if (d->os >= b->systems || (d->disk.sparse && !b->sparse))
            continue;
        const struct system_image* image = b->images + d->os;
        struct pn_switch_choice* target = list->rows + list->count++;
        target->instance = d->disk.id;
        target->os = image->info.os_id;
        put(target->record, d->name);
        put(target->label, d->label);
        put(target->payload, image->file);
    }
}

int pn_switch_pick(struct pn_disk_progress* ui, const struct pn_switch_choices* list,
                   uint32_t running) {
    if (!ui || !ui->menu || !running || !list || !list->count || list->count > PN_SWITCH_ROWS ||
        ui->product != list->product || !switch_terminated(list->boot, sizeof(list->boot)))
        return 0;
    const char* items[PN_SWITCH_ROWS];
    unsigned char index[PN_SWITCH_ROWS];
    unsigned count = 0, active = 0;
    for (unsigned i = 0; i < list->count; i++) {
        const struct pn_switch_choice* row = list->rows + i;
        if (!row->instance || !row->os || !switch_terminated(row->record, sizeof(row->record)) ||
            !pn_stem_ok(row->record, length(row->record)) ||
            !switch_terminated(row->label, sizeof(row->label)) ||
            !switch_terminated(row->payload, sizeof(row->payload)))
            return 0;
        for (unsigned j = 0; j < i; j++)
            if (list->rows[j].instance == row->instance)
                return 0;
        if (row->instance == running) {
            active++;
            continue;
        }
        items[count] = row->label;
        index[count++] = (unsigned char)i;
    }
    if (active != 1)
        return 0;
    ui->read_only = 1;
    ui->countdown = ui->cursor = ui->remember = 0;
    if (!count) {
        items[0] = "Restart Host OS";
        boot_menu(ui, "No other boot records.", items, 1, 0);
        return 0;
    }
    int picked = boot_menu(ui, "", items, count, 0);
    if (picked <= 0 || (unsigned)picked > count)
        return 0;
    const struct pn_switch_choice* target = list->rows + index[picked - 1];
    if (!join(ui->live, 128, list->boot, target->record) ||
        !join(ui->live, 126, ui->live, DISK_FILE))
        return 0;
    put(ui->payload, target->payload);
    put(ui->disk_name, target->record);
    ui->instance_id = target->instance;
    ui->os_id = target->os;
    return 1;
}
#endif

static int alert(struct browser* b, const char* title, const char* desc) {
    const char* items[1];
    items[0] = "OK";
    return b->ui->menu(b->ui, title, desc, items, 1) < 0 ? -1 : 0;
}
static int confirm(struct browser* b, const char* title, const char* body) {
    struct pn_disk_progress* ui = b->ui;
    const char* items[2];
    items[0] = "Yes";
    items[1] = "No";
    ui->mode = PN_MENU_CONFIRM;
    int rc = ui->menu(ui, title, body, items, 2);
    ui->mode = PN_MENU_LIST;
    return rc < 0 ? -1 : rc == 1;
}
static int choose_size(struct browser* b) {
    unsigned n = 0;
    char sizes[PN_DISK_COUNT][8];
    const char* items[PN_DISK_COUNT + 1];
    for (int k = 0; k < (int)PN_DISK_COUNT; k++) {
        put(sizes[n], "00 MiB");
        digits(sizes[n], k);
        items[n] = sizes[n];
        n++;
    }
    struct pn_disk_progress* ui = b->ui;
    items[n] = "Sparse Disk...";
    ui->sparse = 0;
    for (;;) {
        int choice = ui->menu(ui, "Virtual Disk Size", "Fixed size or sparse", items, n + 1);
        if (choice <= (int)n)
            return choice;
        if (!b->sparse) {
            if (alert(b, "Sparse Disk", "Update runtime/host.pnrt.tns.") < 0)
                return -1;
            continue;
        }
        choice = ui->menu(ui, "Sparse Disk Limit", "Grows as data is written", items, n);
        if (choice) {
            ui->sparse = choice > 0;
            return choice;
        }
    }
}
static int choose_os(struct browser* b, const char* title, int except) {
    unsigned n = 0;
    const char** items = b->choices;
    for (unsigned i = 0; i < b->systems; i++)
        if ((int)i != except)
            items[n++] = b->images[i].info.label;
    if (!n)
        return alert(b, title,
                     except < 0 ? "Place a supported PNOS in os/."
                                : "No other supported version in os/.");
    struct pn_disk_progress* ui = b->ui;
    unsigned previous = ui->mode;
    ui->mode = PN_MENU_PICK_SYSTEM;
    int rc = ui->menu(ui, title, "", items, n);
    ui->mode = previous;
    return rc > 0 && except >= 0 && rc > except ? rc + 1 : rc;
}
static int edit_name(struct browser* b, const char* title, char* stem, char dir[128]) {
    struct pn_disk_progress* ui = b->ui;
    const char* detail = "Letters, numbers and dashes";
    for (;;) {
        ui->edit_name = stem;
        int rc = ui->menu(ui, title, detail, 0, 0);
        ui->edit_name = 0;
        if (rc <= 0)
            return rc;
        if (pn_stem_ok(stem, length(stem)) && join(dir, 123 - sizeof(DISK_FILE), b->boot, stem)) {
            int conflict = 0;
            for (unsigned i = 0; i < b->count; i++)
                if (same(b->records[i].name, stem))
                    conflict = 1;
            if (!conflict)
                return 1;
            detail = "Name already in use.";
        } else
            detail = "Choose a shorter record name.";
    }
}

struct child {
    unsigned skip, kind, bytes;
    char name[256];
};
static int child_visit(void* owner, const char* name, uint32_t kind, uint32_t bytes) {
    struct child* c = owner;
    if (same(name, ".") || same(name, "..") || c->kind)
        return 0;
    if (c->skip) {
        --c->skip;
        return 0;
    }
    if ((kind != 1 && kind != 2) || !safe_name(name) || length(name) >= sizeof(c->name))
        return -1;
    put(c->name, name);
    c->kind = kind;
    c->bytes = bytes;
    return 0;
}
static int copy_file(const char* from, const char* to, uint32_t bytes, uint8_t* buffer) {
    PN_FILE* in = pn_fopen(from, "rb");
    PN_FILE* out = in && absent(to) ? pn_fopen(to, "wb") : 0;
    int ok = out != 0;
    while (ok && bytes) {
        uint32_t n = bytes > CHUNK ? CHUNK : bytes;
        ok = read_all(in, buffer, n) && pn_fwrite(buffer, 1, n, out) == n && !pn_ferror(out);
        bytes -= n;
    }
    if (ok && !at_end(in))
        ok = 0;
    if (in && pn_fclose(in))
        ok = 0;
    if (out && pn_fclose(out))
        ok = 0;
    return ok;
}
/* Walk independently of native file handles. Source and destination paths
 * are reused through recursion. Delete always visits the first remaining item.
 */
enum tree_op { MEASURE, COPY, ERASE };
struct tree {
    char src[256], dst[256];
    struct child child;
    unsigned bytes;
    enum tree_op op;
    uint8_t* buffer;
};
static int visit_tree(struct browser* b, struct tree* t) {
    unsigned a = length(t->src), d = length(t->dst), n = 0;
    for (;;) {
        struct child* c = &t->child;
        c->kind = 0;
        c->skip = n;
        if (!scan(t->src, child_visit, c))
            return 0;
        if (!c->kind)
            return t->op != ERASE || !pn_rmdir(t->src);
        if (!join(t->src, 252, t->src, c->name) ||
            (t->op != ERASE && !join(t->dst, 252, t->dst, c->name)))
            return 0;
        if (t->op == MEASURE) {
            if (c->bytes > 128u * 1024u * 1024u || t->bytes > 128u * 1024u * 1024u)
                return 0;
            t->bytes += 2048 + ((c->bytes + 2047) & ~2047u);
        }
        if (c->kind == 2) {
            if (t->op == COPY && pn_mkdir(t->dst, 0700))
                return 0;
            if (!visit_tree(b, t))
                return 0;
        } else if (t->op == COPY) {
            if (!copy_file(t->src, t->dst, c->bytes, t->buffer))
                return 0;
        } else if (t->op == ERASE && pn_unlink(t->src))
            return 0;
        t->src[a] = 0;
        t->dst[d] = 0;
        if (t->op != ERASE)
            ++n;
    }
}
static int erase_tree(struct browser* b, const char* dir) {
    struct tree t = {0};
    t.op = ERASE;
    put(t.src, dir);
    return visit_tree(b, &t);
}
static uint32_t fresh_id(struct browser* b, const char* name) {
    uint32_t now = b->ui->ops ? b->ui->ops->ticks(b->ui->owner) : 0;
    uint32_t id = pncp_crc32_extend(now ^ b->note.generation, name, length(name));
    for (;; id++) {
        if (!id || id == b->note.last)
            continue;
        unsigned i = 0;
        while (i < b->count && b->records[i].disk.id != id)
            i++;
        if (i == b->count)
            return id;
    }
}
static int new_record(struct browser* b, const struct instance* source, uint32_t* selected) {
    struct pn_disk_progress* ui = b->ui;
    char stem[NAME_LEN] = {0}, dir[128], dest[128], nest[128];
    int os = 0, slot = 0;
    for (;;) {
        int rc = edit_name(b, source ? "Clone Boot Record" : "New Boot Record", stem, dir);
        if (rc <= 0)
            return rc;
        if (source) {
            os = source->os;
            slot = source->disk.slot;
            ui->sparse = source->disk.sparse;
            break;
        }
        for (;;) {
            rc = choose_os(b, "Operating System", -1);
            if (rc < 0)
                return -1;
            if (!rc)
                break;
            os = rc - 1;
            rc = choose_size(b);
            if (rc < 0)
                return -1;
            if (rc) {
                slot = rc - 1;
                break;
            }
        }
        if (rc)
            break;
    }
    struct tree files = {0};
    if (!join(dest, sizeof(dest), dir, DISK_FILE) || !join(nest, sizeof(nest), dir, "nest") ||
        !join(files.dst, sizeof(files.dst), dir, "ndless"))
        return alert(b, "Boot Manager", "Path too long.");
    if (source) {
        if (!join(files.src, sizeof(files.src), b->boot, source->name) ||
            !join(files.src, sizeof(files.src), files.src, "ndless") || !visit_tree(b, &files))
            return alert(b, "Clone", "Cannot read the Ndless folder.");
    }
    unsigned cost = source ? source->disk.physical : disk_bytes(slot);
    if (!source && ui->sparse)
        cost = SP_DATA;
    if (pnnest_disk_space31(b->host, cost + files.bytes + 8192u + (ui->sparse ? SP_KEEP : 0)))
        return alert(b, "Storage", "Not enough free space.");
    if (pn_mkdir(dir, 0700))
        return alert(b, "Boot Manager", "Cannot create folder. Check name.");
    int ok = !pn_mkdir(nest, 0700) && !pn_mkdir(files.dst, 0700);
    if (ok && source) {
        files.op = COPY;
        files.buffer = pn_malloc(CHUNK);
        ok = files.buffer && visit_tree(b, &files);
        if (files.buffer)
            pn_free(files.buffer);
    }
    if (ok) {
        put(ui->payload, b->images[os].file);
        ui->instance_id = fresh_id(b, stem);
        ok = source ? pn_clone(dest, ui) : pn_create(dest, slot, ui, b->host);
    }
    if (ok <= 0) {
        /* Only this newly acquired directory is owned by this operation. */
        if (absent(dest))
            erase_tree(b, dir);
        if (ok == -2)
            return alert(b, "Storage", "Not enough space for system files.");
        return alert(b, "Boot Manager", "Could not finish creating the disk.");
    }
    *selected = ui->instance_id;
    return 1;
}
#ifndef PN_BUILD_SHA
#define PN_BUILD_SHA "local"
#endif
static int information(struct browser* b, const char* title, const char* footer,
                       const char* const* rows, unsigned count) {
    b->ui->mode = PN_MENU_INFO;
    int rc = b->ui->menu(b->ui, title, footer, rows, count);
    b->ui->mode = PN_MENU_LIST;
    return rc < 0 ? -1 : 0;
}
static void number(char* dest, unsigned n) {
    if (n >= 10) {
        *dest++ = (char)('0' + n / 10);
    }
    *dest++ = (char)('0' + n % 10);
    *dest = 0;
}
static int about(struct browser* b) {
    const char* rows[12];
    if (b->ui->describe)
        b->ui->describe(b->ui);
    const struct pn_disk_progress* ui = b->ui;
    char memory[10];
    number(memory, ui->ram_mib);
    put(memory + length(memory), " MiB");
    char systems[4], records[4];
    number(systems, b->systems);
    number(records, b->count);
    rows[0] = "Model";
    rows[1] = ui->model ? ui->model : "Unknown";
    rows[2] = "Host OS";
    rows[3] = ui->stock_version ? ui->stock_version : "Unknown";
    rows[4] = "RAM";
    rows[5] = ui->ram_mib ? memory : "Unknown";
    rows[6] = "Systems";
    rows[7] = systems;
    rows[8] = "Records";
    rows[9] = records;
#if defined(PN_DEBUG_ALLOW_CAS) && PN_DEBUG_ALLOW_CAS
    rows[10] = "Debug SHA";
#else
    rows[10] = "Build SHA";
#endif
    rows[11] = PN_BUILD_SHA;
    return information(b, "About phoeNirvana", "github.com/zyf722/phoeNirvana", rows, 12);
}
static void hex_word(char* out, uint32_t value) {
    for (unsigned i = 0; i < 8; i++)
        out[i] = "0123456789ABCDEF"[(value >> (28 - 4 * i)) & 15u];
    out[8] = 0;
}
#if defined(PN_UNIFIED) && !defined(__arm__) && !defined(__thumb__)
/* The native file-backed manager has no retained hardware slot. */
__attribute__((weak)) int pn_last_boot_words(unsigned int words[14]) {
    (void)words;
    return 0;
}
#endif
static int last_boot(struct browser* b) {
#ifdef PN_UNIFIED
    unsigned int w[14];
    int status = pn_last_boot_words(w);
    if (status == -1)
        return alert(b, "Last Boot Diags", "Diagnostic memory is unavailable.");
    if (status == -2)
        return alert(b, "Last Boot Diags", "Incomplete boot record.");
    if (status == 1) {
        /* Keep the reader's D/T/A/B order. Their meanings vary by stage. */
        static const uint8_t indexes[][2] = {{11, 12}, {4, 5}, {8, 9}, {10, 13}, {2, 3}};
        char values[6][18];
        const char* rows[12];
        rows[0] = "Stage/Error";
        rows[2] = "D  Details";
        rows[4] = "T  Build tag";
        rows[6] = "A  Context";
        rows[8] = "B  Context";
        rows[10] = "Attempt/Seq";
        put(values[0], "S00     E");
        values[0][1] += w[6] / 10;
        values[0][2] += w[6] % 10;
        hex_word(values[0] + 9, w[7]);
        rows[1] = values[0];
        for (unsigned i = 0; i < 5; ++i) {
            char* pair = values[i + 1];
            hex_word(pair, w[indexes[i][0]]);
            pair[8] = ' ';
            hex_word(pair + 9, w[indexes[i][1]]);
            rows[2 * i + 3] = pair;
        }
        return information(b, "Last Boot Diags", "Only the stage number is decimal.", rows, 12);
    }
#endif
    return alert(b, "Last Boot Diags", "No boot record in memory.");
}
static int properties(struct browser* b, const struct instance* d) {
    char size[28] = "00 MiB", id[9], path[128], root[128];
    digits(size, d->disk.slot);
    if (d->disk.sparse) {
        unsigned bytes = d->disk.physical;
        unsigned fraction = ((bytes & 1048575u) * 100u + 524288u) >> 20;
        number(size, (bytes >> 20) + (fraction == 100));
        char* end = size + length(size);
        *end++ = '.';
        if (fraction == 100)
            fraction = 0;
        if (fraction < 10)
            *end++ = '0';
        number(end, fraction);
        end += length(end);
        put(end, " / 00 MiB");
        digits(end + 3, d->disk.slot);
    }
    hex_word(id, d->disk.id);
    if (!join(root, sizeof root, b->boot, d->name))
        return alert(b, "Properties", "Invalid record path.");
    /* The publisher marks unavailable optional services in the unused
     * tail after the profile label. Old profiles have zero padding. */
    const char* label = b->images[d->os].info.label;
    int na = !label[25] && label[26] == 1;
    int missing = 0;
    PN_FILE* f = !na && join(path, sizeof path, root, "ndless/ndless_resources.tns")
                     ? current(path, &missing)
                     : 0;
    const char* ndless = na ? "N/A" : f ? "Present" : missing ? "Absent" : "Unknown";
    if (f)
        pn_fclose(f);
    const char* rows[12];
    rows[0] = "Name";
    rows[1] = d->name;
    rows[2] = "System";
    rows[3] = b->images[d->os].info.label;
    rows[4] = "Disk size";
    rows[5] = size;
    rows[6] = na ? "Ndless" : "Ndless file";
    rows[7] = ndless;
    rows[8] = "Last boot";
    rows[9] = d->disk.id == b->note.last ? "Yes" : "No";
    rows[10] = "Volume ID";
    rows[11] = id;
    put(path, "boot/");
    put(path + 5, d->name);
    put(path + length(path), "/");
    return information(b, "Record Properties", path, rows, 12);
}
static int global_settings(struct browser* b) {
    const char* options[4];
    options[1] = "Operating Systems";
    options[2] = "About phoeNirvana";
    options[3] = "Last Boot Diags";
    struct pn_disk_progress* ui = b->ui;
    for (;;) {
        char delay[36] = "Auto Boot Delay...     ";
        if (b->note.delay) {
            number(delay + 23, b->note.delay);
            put(delay + length(delay), "s");
        } else
            put(delay + 23, "Off");
        options[0] = delay;
        int rc = ui->menu(ui, "Settings", "", options, 4);
        if (rc <= 0)
            return rc;
        if (rc == 1) {
            const char* labels[6];
            labels[0] = "Off";
            labels[1] = "3 seconds";
            labels[2] = "5 seconds";
            labels[3] = "10 seconds";
            labels[4] = "15 seconds";
            labels[5] = "30 seconds";
            static const uint8_t times[] = {0, 3, 5, 10, 15, 30};
            rc = ui->menu(ui, "Auto Boot Delay", "Any key stops the countdown", labels, 6);
            if (rc < 0)
                return -1;
            if (rc) {
                struct preference p = b->note;
                p.delay = times[rc - 1];
                if (save_note(ui->prefs, &p))
                    b->note = p;
                else if (alert(b, "Settings", "Cannot save the boot delay.") < 0)
                    return -1;
            }
        } else if (rc == 2) {
            const char** systems = b->choices;
            for (unsigned i = 0; i < b->systems; ++i)
                systems[i] = b->images[i].info.label;
            ui->mode = PN_MENU_SYSTEMS;
            rc = ui->menu(ui, options[1], issue_text(b), systems, b->systems);
            ui->mode = PN_MENU_LIST;
            if (rc < 0)
                return -1;
        } else if ((rc == 3 ? about(b) : last_boot(b)) < 0)
            return -1;
    }
}
static int pending(struct browser* b, const struct instance* d) {
    struct pnnm_work* w = pn_malloc(sizeof(*w));
    if (!w)
        return 1;
    int rc = pnnm_check(w, FAMILY(b->ui, disk_id)[d->disk.slot], native_scan);
    pn_free(w);
    return rc != 0;
}
static int expansion_full(struct browser* b, unsigned from, unsigned to) {
    /* Budget the log, two file metadata sectors and additional REL index
     * pages. A direct jump by several steps also grows the host index. */
    unsigned extra = disk_bytes(to) - disk_bytes(from);
    unsigned overhead = (BD_HEAD + 16u + BD_SEC - 1) / BD_SEC + 2;
    for (unsigned off = 0; off < extra; off += BD_GROUP * BD_SEC)
        ++overhead;
    return pnnest_disk_space31(b->host, extra + overhead * BD_SEC);
}
/* The old disk can only be offered when still live. Never hand an interrupted
 * expansion to the resident driver, even if the user wants to boot anyway. */
static int expand_disk(struct browser* b, unsigned slot) {
    struct pn_disk_progress* ui = b->ui;
    if (pn_resize(slot, ui))
        return 1;
    char moving[128];
    if (!bd_sibling(ui->live, moving, "expanding.pnvd.tns") || !absent(moving) || absent(ui->live))
        return stop(ui, "Reopen launcher to finish expansion.");
    return 0;
}
static int busy(struct pn_disk_progress* ui, const char* title, const char* detail) {
    ui->mode = PN_MENU_BUSY;
    int rc = ui->menu(ui, title, detail, 0, 0);
    ui->mode = PN_MENU_LIST;
    return rc;
}
static int remove_record(struct browser* b, const struct instance* d, const char* dir) {
    char line[144];
    put(line, "Delete boot record\n\"");
    put(line + length(line), d->name);
    put(line + length(line), "\"?");
    int rc = confirm(b, "Delete Boot Record", line);
    if (rc <= 0)
        return rc;
    put(line, "This permanently deletes\n");
    char* path = line + length(line);
    put(path, "boot/");
    put(path + 5, d->name);
    put(path + length(path), "/");
    char* end = path + length(path);
    put(end, "\nand everything inside it, including\nthe disk, documents, Ndless "
             "and Nest.");
    rc = confirm(b, "Please Confirm Again", line);
    if (rc <= 0)
        return rc;
    *end = 0;
    rc = busy(b->ui, "Deleting Boot Record", path);
    if (rc < 0)
        return rc;
    if (!erase_tree(b, dir))
        return alert(b, "Delete", "Some files could not be removed.");
    return 1;
}
/* A PNOS ID is opaque. Compare dotted release labels for the document
 * compatibility hint only. Neither installation nor discovery uses this. */
static int older_release(const char* next, const char* current) {
    for (;;) {
        unsigned a = 0, b = 0;
        if (*next < '0' || *next > '9' || *current < '0' || *current > '9')
            return 1;
        while (*next >= '0' && *next <= '9')
            a = a * 10 + (*next++ - '0');
        while (*current >= '0' && *current <= '9')
            b = b * 10 + (*current++ - '0');
        if (a != b)
            return a < b;
        if (*next != '.' || *current != '.')
            return 0;
        next++;
        current++;
    }
}
static int disk_options(struct browser* b, const struct instance* d) {
    char sizes[PN_DISK_COUNT][28];
    const char* items[PN_DISK_COUNT + 2];
    unsigned n = 0;
    int sparse = d->disk.sparse;
    const char* title = sparse ? "Sparse Disk" : "Virtual Disk";
    const char* prefix = sparse ? "Raise limit to " : "Expand to ";
    for (unsigned slot = d->disk.slot + 1; slot < PN_DISK_COUNT; ++slot) {
        put(sizes[n], prefix);
        char* amount = sizes[n] + length(prefix);
        put(amount, "00 MiB");
        digits(amount, slot);
        items[n] = sizes[n];
        ++n;
    }
    unsigned choices = n;
    if (sparse)
        items[choices++] = "Reclaim Free Space...";
    items[choices++] = sparse ? "Convert to Fixed..." : "Convert to Sparse...";
    int rc = b->ui->menu(b->ui, title, d->name, items, choices);
    if (rc <= 0)
        return rc;
    unsigned choice = (unsigned)rc - 1;
    if (pending(b, d))
        return alert(b, "Nest", "Complete pending transfers first.");
    if (choice < n) {
        unsigned slot = d->disk.slot + choice + 1;
        if (sparse ? pnnest_disk_space31(b->host, SP_KEEP + 3 * SP_BLOCK)
                   : expansion_full(b, d->disk.slot, slot))
            return alert(b, "Storage", "Not enough space for expansion.");
        put(sizes[choice] + length(sizes[choice]), "?");
        rc = confirm(b, title, sizes[choice]);
        if (rc <= 0)
            return rc;
        rc = expand_disk(b, slot);
        return rc ? rc : alert(b, title, "Expansion failed. Check disk state.");
    }
    int reclaim = sparse && choice == n;
    if (!sparse && !b->sparse)
        return alert(b, "Sparse Disk", "Update runtime/host.pnrt.tns.");
    title = reclaim ? "Reclaim Free Space" : sparse ? "Convert to Fixed" : "Convert to Sparse";
    rc = confirm(b, title,
                 reclaim ? "Release unused blocks on the host?"
                         : "Convert and keep all files?\nThe disk limit stays the same.");
    if (rc <= 0)
        return rc;
    rc = pn_repack(b->ui, &d->disk, b->host, reclaim || !sparse);
    if (rc == 2)
        return alert(b, title, "No free blocks to reclaim.");
    if (rc == -4)
        return alert(b, title, "Host cannot shorten files. Disk unchanged.");
    if (rc == -2)
        return alert(b, "Storage",
                     (reclaim || !sparse) ? "Not enough space for the journal."
                                          : "Not enough space for a temporary copy.");
    if (rc == -3)
        return stop(b->ui, "Reopen launcher to finish disk maintenance.");
    if (!rc)
        return alert(b, title, "Could not copy disk. Disk unchanged.");
    return 1;
}
static int record_menu(struct browser* b, unsigned k, uint32_t* selected) {
    struct pn_disk_progress* ui = b->ui;
    const struct instance* d = b->records + k;
    const char* items[8];
    items[0] = "Boot";
    items[1] = "Rename...";
    items[2] = "Clone...";
    items[3] = d->disk.sparse ? "Sparse Disk..." : "Virtual Disk...";
    items[4] = "Upgrade Operating System...";
    items[5] = "Reinstall Operating System...";
    items[6] = "Properties";
    items[7] = "Delete...";
    int action;
    if (d->os >= b->systems) {
        /* Maintenance remains available with the package parked on a PC. */
        const int map[] = {b->systems ? 5 : 7, 2, b->systems ? 7 : 8, 4, 8};
        const char* menu[5];
        unsigned count = b->systems ? 5 : 4;
        for (unsigned i = 0; i < count; ++i)
            menu[i] = items[map[i] - 1];
        action =
            ui->menu(ui, "OS Package Missing", "Copy .pnos.tns to os/ and relaunch.", menu, count);
        if (action > 0)
            action = map[action - 1];
    } else
        action = ui->menu(ui, "Boot Options", d->name, items, 8);
    if (action <= 0)
        return action;
    if (action == 1)
        return 2;
    if (action == 3)
        return new_record(b, d, selected);
    if (action == 7)
        return properties(b, d);
    char dir[128];
    if (!join(dir, sizeof(dir), b->boot, d->name))
        return 0;
    if (action == 2) {
        char stem[NAME_LEN], dest[128];
        put(stem, d->name);
        int rc = edit_name(b, "Rename Boot Record", stem, dest);
        if (rc <= 0)
            return rc;
        if (pending(b, d))
            return alert(b, "Nest", "Complete pending transfers first.");
        if (pn_rename(dir, dest))
            return alert(b, "Rename", "Cannot rename this folder.");
        return 1;
    }
    if (action == 8)
        return remove_record(b, d, dir);
    if (action == 4)
        return disk_options(b, d);
    unsigned os = d->os;
    if (action == 5) {
        int rc = choose_os(b, "Upgrade Operating System", d->os);
        if (rc <= 0)
            return rc;
        os = rc - 1;
    }
    if (pending(b, d))
        return alert(b, "Nest", "Complete pending transfers first.");
    {
        char msg[112];
        const char* from = b->images[d->os].info.label;
        const char* to = b->images[os].info.label;
        if (action == 5) {
            put(msg, "From  ");
            put(msg + length(msg), from);
            put(msg + length(msg), "\nTo    ");
            put(msg + length(msg), to);
            if (older_release(to, from))
                put(msg + length(msg), "\nOlder OS may not open newer files.");
        } else {
            put(msg, to);
            put(msg + length(msg), "\nReplace system files only?");
        }
        int rc = confirm(b, action == 5 ? "Upgrade Operating System" : "Reinstall Operating System",
                         msg);
        if (rc <= 0)
            return rc;
        put(ui->payload, b->images[os].file);
        if (action == 5 && busy(ui, "Preparing OS Update", to) < 0)
            return -1;
        rc = pn_upgrade(ui, b->images[os].info.os_id, b->host);
        if (rc == -2)
            return alert(b, "Storage", "Not enough space for update data.");
        if (rc == -3)
            return stop(ui, "Reopen launcher to finish update.");
        if (rc < 0)
            return alert(b, "Operating System", "Cannot load target OS. Disk unchanged.");
        if (!rc)
            return alert(b, "Operating System", "Could not update system resources.");
    }
    return 1;
}
static int manager(struct browser* b) {
    struct pn_disk_progress* ui = b->ui;
    if (!roots(b))
        return stop(ui, "Move the launcher to a shorter path.");
    ui->read_only = 0;
    ui->remember = 0;
    ui->mode = PN_MENU_LIST;
    ui->edit_name = 0;
    int available = pn_catalog_read(&b->catalog, b->os, ui);
    b->issue = b->catalog.issue;
    b->sparse = available && b->catalog.sparse;
    if (available && !discover(b, 0)) {
        b->issue = PN_CATALOG_OS_DIR;
        b->systems = 0;
    }
    /* Keep supported but absent source versions out of the OS picker.
     * On small hosts an owner can park the old PNOS on a PC before
     * transferring its replacement. No second registry or disk scan. */
    b->known = b->systems;
    for (unsigned i = 0; i < b->catalog.count && b->known < MAX_OS; ++i) {
        uint32_t id = b->catalog.ids[i];
        if (find_os(b, id) != b->systems)
            continue;
        struct system_image* absent = b->images + b->known++;
        struct pn_os_info* info = &absent->info;
        info->os_id = id;
        memcpy(info->label, b->catalog.profiles[i].label, sizeof(info->label));
        absent->file[0] = 0;
    }

    (void)load_note(ui->prefs, &b->note);
    uint32_t selected = b->note.last;
    int first = !ui->force_menu;
    int refresh = 1;
    for (;;) {
        if (refresh) {
            b->count = 0;
            b->skipped = 0;
            if (!discover(b, 1) && b->known) {
                if (b->count || pn_mkdir(b->boot, 0700) || !discover(b, 1))
                    return stop(ui, "Cannot read the boot folder.");
            }
        }
        refresh = 0;
        const char* items[MAX_RECORDS + 1];
        ui->cursor = 0;
        ui->countdown = 0;
        for (unsigned i = 0; i < b->count; i++) {
            const struct instance* d = b->records + i;
            const struct system_image* image = b->images + d->os;
            b->choices[i] = !b->known ? "" : d->os < b->systems ? 0 : image->info.label;
            items[i] = d->label;
            if (d->disk.id == selected) {
                ui->cursor = i;
                if (first && !b->choices[i])
                    ui->countdown = b->note.delay;
            }
        }
        items[b->count] = "Create New Boot Record...";
        b->choices[b->count] = 0;
        first = 0;
        const char* detail = b->systems ? "" : issue_text(b);
        if (!b->count && b->skipped && b->issue == PN_CATALOG_OK)
            detail = b->skipped;
        int rc = boot_menu(ui, detail, items, b->count + 1, b->choices);
        unsigned k = ui->cursor;
        ui->cursor = 0;
        if (rc == PN_MENU_GLOBAL) {
            if (k < b->count)
                selected = b->records[k].disk.id;
            if (global_settings(b) < 0)
                return -1;
            continue;
        }
        if (rc != PN_MENU_OPTIONS) {
            if (rc <= 0)
                return -1;
            k = rc - 1;
        }
        if (!b->known || k == b->count) {
            if (!b->systems && b->issue != PN_CATALOG_OK) {
                const char* hint =
                    b->issue == PN_CATALOG_MISMATCH
                        ? "Check guest.pnrt.tns format and\nstandard or debug edition."
                        : detail;
                if ((k < b->count || rc != PN_MENU_OPTIONS) && alert(b, "Boot Manager", hint) < 0)
                    return -1;
                continue;
            }
            refresh = rc != PN_MENU_OPTIONS;
            if (rc != PN_MENU_OPTIONS && new_record(b, 0, &selected) < 0)
                return -1;
            continue;
        }
        if (k > b->count || !resolve(b, b->records + k))
            return -1;
        selected = ui->instance_id;
        /* Listing never walks large files to EOF. The full extent map and
         * identity must agree before boot, cleanup or any maintenance. */
        struct pn_record current_disk;
        if (!pn_record_read(ui->live, ui->cx, &current_disk) || current_disk.id != selected ||
            current_disk.os_id != ui->os_id) {
            if (alert(b, "Disk Status", "Cannot open this disk.\nCheck disk.pnvd.tns.") < 0)
                return -1;
            refresh = 1;
            continue;
        }
        b->records[k].disk = current_disk;
        if (rc == PN_MENU_OPTIONS || b->records[k].os >= b->systems) {
            refresh = 1;
            rc = record_menu(b, k, &selected);
            if (rc < 0)
                return -1;
            if (rc != 2)
                continue;
        }
        if (b->records[k].disk.sparse && !b->sparse) {
            if (alert(b, "Sparse Disk", "Update runtime/host.pnrt.tns.") < 0)
                return -1;
            continue;
        }
        if (b->records[k].disk.sparse &&
            pnnest_disk_space31(b->host, 1u << 20) == PNNEST_NO_SPACE) {
            rc = confirm(b, "Host storage low",
                         "Less than 1 MiB free on host.\nWrites may fail. Boot anyway?");
            if (rc < 0)
                return -1;
            if (!rc)
                continue;
        }
        ui->remember = selected != b->note.last;
        ui->force_menu = 1;
        return b->records[k].disk.slot;
    }
}
int pn_disk_select(const char* source, uint8_t* scratch, const struct pnnest_handoff* host,
                   struct pn_disk_progress* ui) {
    (void)source;
    struct browser* b = pn_malloc(sizeof(*b));
    if (!b)
        return stop(ui, "Close documents and retry.");
    memset(b, 0, sizeof(*b));
    /* The loader reserves 8192 bytes ahead of the persistent handoff.
     * Reuse that window for names between enumeration and file I/O. */
    b->names = (void*)scratch;
    b->ui = ui;
    b->host = host;
    int rc = manager(b);
#ifdef PN_RESIDENT_SWITCH
    if (ui->switch_choices) {
        ui->switch_choices->count = 0;
        if (rc >= 0)
            snapshot_choices(b, ui->switch_choices);
    }
#endif
    pn_free(b);
    return rc;
}
