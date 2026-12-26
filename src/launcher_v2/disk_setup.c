/* SPDX-License-Identifier: MIT
 * Original-OS file operations only. An existing disk is never a write target.
 * The setup dictionary is outside the PNCZ stream and never enters guest RAM.
 */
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
static int stop(struct pn_disk_progress* ui, const char* msg) {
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
static int choose_size(struct pn_disk_progress* ui, int current_slot) {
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
                             create ? "Save disk.pnsc.tns beside the launcher?"
                                    : "Keep the old disk as backup.pnsc.tns?",
                             create ? label : grow);
        if (action < 0)
            return -2;
        if (action == 2)
            return slot;
    }
}
static int choose(struct pn_disk_progress* ui, int current_slot) {
    ui->can_back = 1;
    int slot = choose_size(ui, current_slot);
    ui->can_back = 0;
    return slot;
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
int pn_disk_tail(PN_FILE* f) {
    uint8_t last;
    return !pn_fseek(f, PN_SETUP_BYTES - 1, 0) && read_all(f, &last, 1) && at_end(f);
}
static int expand(PN_FILE* input, PN_FILE* output, int slot, uint8_t* buf,
                  struct pn_disk_progress* ui) {
    /* Dictionary runs are often only one sector. Pack them into the existing
     * buffer and reuse a full constant block until another run changes it. */
    unsigned written = 0, used = 0, next = 0, solid = 2;
    for (unsigned run = pn_first[slot]; run < pn_first[slot + 1]; run++) {
        unsigned index = pn_runs[run].index, left = pn_runs[run].count * 2048u;
        if (index >= 2) {
            if (next != index && pn_fseek(input, PN_BASE_BYTES + 2048u * (index - 2), 0))
                return 0;
            next = index + pn_runs[run].count;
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
            if (used == CHUNK || (!left && run + 1 == pn_first[slot + 1])) {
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
    return equal(hash, pn_disk_hash[slot], 32);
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
#if PN_BASE_BYTES
    ok = ok && read_all(input, buf, 128) && equal(buf, pn_expected_header, 128);
#endif
    if (!ok || !pn_disk_tail(input)) {
        if (input)
            pn_fclose(input);
#if PN_BASE_BYTES
        return stop(ui, "Copy the full payload.pncz.tns first.");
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
    ui->size = CHUNK;
    ui->mib = 16u * (slot + 1);
    ui->draw(ui, 0, 0);
    PN_FILE* out = pn_fopen(PART, "wb");
    ok = out && expand(input, out, slot, buf, ui);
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
/* Stock stdio accepts /documents paths, REL expects A:\documents paths.
 * Both are derived from the same captured native directory. */
static int beside(char out[128], const struct pnnest_handoff* host, const char* name) {
    const char* q = host->launcher_queue;
    unsigned n = 0;
    while (n < 118 && q[n])
        n++;
    if (n < 8 || n == 118 || q[n - 6] != '\\')
        return 0;
    unsigned j = 0;
    for (unsigned i = 2; i < n - 5; i++)
        out[j++] = q[i] == '\\' ? '/' : q[i];
    do {
        out[j++] = *name;
    } while (*name++);
    return 1;
}
static int absent(const char* path) {
    int missing;
    PN_FILE* f = current(path, &missing);
    if (f)
        pn_fclose(f);
    return missing;
}
static int identify(const char* path, uint8_t* buf, int full) {
    int missing;
    PN_FILE* f = current(path, &missing);
    if (!f)
        return missing ? -1 : -2;
    int slot = -2;
    /* The capacity is shared by different guest families. Match the UUID
     * in the same read, before offering Start system or Grow disk. */
    if (read_all(f, buf, full ? 2048 : 48)) {
        for (int i = 0; i < (int)PN_DISK_COUNT; i++) {
            if (!equal(buf + 20, pn_disk_id[i] + 16, 4))
                continue;
            if (!equal(buf + 32, pn_disk_id[i], 16)) {
                slot = -3;
                break;
            }
            if (full) {
                struct pnst_identity id;
                if (pnst_validate_header(buf, 2048, disk_bytes(i), pn_disk_id[i], capacity(i) * 512,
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
int pn_disk_select(const char* path, uint8_t* scratch, const struct pnnest_handoff* host,
                   struct pn_disk_progress* ui) {
    ui->created = 0;
    if (!beside(ui->live, host, "disk.pnsc.tns"))
        return stop(ui, "Move the launcher to a shorter path.");
    int slot = identify(ui->live, scratch, 0);
    if (slot >= 0)
        return slot;
    if (slot == -3)
        return stop(ui, "Disk ID does not match this launcher.");
    if (slot != -1)
        return stop(ui, "Cannot read the disk. Nothing changed.");
    char backup[128];
    if (!beside(backup, host, "backup.pnsc.tns") || !absent(backup))
        return stop(ui, "Check backup.pnsc.tns before creating a disk.");
    for (;;) {
        slot = choose(ui, -1);
        if (slot >= 0)
            break;
        if (slot == -2)
            return -1;
        const char* items[2];
        items[0] = "Create disk";
        items[1] = "Exit";
        int a;
        do {
            a = ui->menu(ui, "Boot Menu", "No disk beside launcher", items, 2);
        } while (a == 0);
        if (a != 1)
            return -1;
    }
    unsigned bytes = disk_bytes(slot);
    if (pnnest_disk_space31(host, bytes))
        return stop(ui, "Check free space or choose a smaller disk.");
    uint8_t* buf = pn_malloc(CHUNK);
    if (!buf)
        return stop(ui, "Close documents and retry.");
    int result = create(path, slot, bytes, buf, ui);
    pn_free(buf);
    ui->created = result >= 0;
    return result;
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
    int ok =
        t.out && pn_grow(&io, buf, pn_disk_id[src], pn_disk_id[dst]) && t.bytes == disk_bytes(dst);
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
static int native_scan(const char* path, pnnest_rel31_visit visit, void* owner) {
    return pnnest_rel31_scan(path, visit, owner);
}
int pn_boot_menu(int slot, struct pn_disk_progress* ui) {
    char detail[] = "00 MiB    disk.pnsc.tns";
    digits(detail, slot);
    const char* items[3];
    unsigned count = 0;
    items[count++] = "Start system";
    if (slot + 1 < (int)PN_DISK_COUNT)
        items[count++] = "Grow disk";
    items[count++] = "Exit";
    for (;;) {
        int a = ui->menu(ui, "Boot Menu", detail, items, count);
        if (a < 0 || a == (int)count)
            return 0;
        if (a == 1)
            return 1;
        if (a != 2)
            continue;
        int dst = choose(ui, slot);
        if (dst == -2)
            return 0;
        if (dst < 0)
            continue;
        ui->destination = dst;
        return 2;
    }
}
void pn_disk_manage(int slot, uint8_t* scratch, const struct pnnest_handoff* host,
                    struct pn_disk_progress* ui) {
    char backup[128];
    int dst = ui->destination;
    if (dst <= slot || dst >= (int)PN_DISK_COUNT || !beside(backup, host, "backup.pnsc.tns"))
        return;
    if (identify(ui->live, scratch, 1) != slot) {
        stop(ui, "Check disk file.");
        return;
    }
    if (!absent(backup)) {
        stop(ui, "Move backup.pnsc.tns aside first.");
        return;
    }
    if (pnnest_disk_space31(host, disk_bytes(dst))) {
        stop(ui, "Both disks will not fit. Use the PC tool.");
        return;
    }
    struct pnnm_work* w = pn_malloc(sizeof(*w));
    if (!w) {
        stop(ui, "Close documents and retry.");
        return;
    }
    int rc = pnnm_check(w, pn_disk_id[slot], native_scan);
    pn_free(w);
    if (rc) {
        stop(ui, "Check pending Nest transfers before continuing.");
        return;
    }
    int result = resize_disk(slot, dst, backup, ui->live, ui);
    if (result == 1)
        stop(ui, "Disk expanded. Original saved as backup.pnsc.tns.");
    else if (result < 0)
        stop(ui, "Rename backup.pnsc.tns to disk.pnsc.tns.");
    else
        stop(ui, "Could not expand. Original unchanged.");
}
