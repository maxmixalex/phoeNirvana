/* SPDX-License-Identifier: MIT
 * Original-OS file operations only. An existing disk is never a write target.
 * The setup dictionary is outside the PNCZ stream and never enters guest RAM.
 */
#include "disk_family.h"
#include "disk_grow.h"
#include "pnsc_transaction.h"
#include "../nest/pn_nest_maintenance.h"
extern uint32_t pncp_crc32_extend(uint32_t, const void*, uint32_t);
#include "disk_setup.h"
#include "expected_image.h"
#include "pn_nest_setup_capacity31.h"
#include "pn_nest.h"
#include "Sha256.h"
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
extern int pn_control_irqs(int);
extern void pn_show_dialog(int, const void*, const void*, const char**);
extern int pn_choice3(int, const void*, const void*, const void*, int, const void*, int,
                      const void*, int, const char**);
extern int pnnest_disk_space31(const struct pnnest_handoff*, uint32_t);
#include "../installer/pn_settings_language.h"

#define LEGACY "/phoe-os.pnsc"
#define WORK "/documents/phoe-DiskSetup"
#define PART WORK "/partial.tns"
#define CHUNK 32768u
#define PN_LABEL(en, zh) (chinese ? u##zh : u##en)

static int ask(const uint16_t* body, const uint16_t* a, const uint16_t* b, const uint16_t* c) {
    const char* dlg[] = {"DLG", 0};
    int mask = pn_control_irqs(0), answer = 0;
    if (c)
        answer = pn_choice3(0, u"phoeNirvana", body, a, 1, b, 2, c, 3, dlg);
    else
        pn_show_dialog(0, u"phoeNirvana", body, dlg);
    pn_control_irqs(mask);
    return answer;
}
static int stop(const uint16_t* msg) {
    ask(msg, 0, 0, 0);
    return -1;
}
static int language(void) {
    unsigned lang = pm_current_language();
    return lang == PM_ZH_CN || lang == PM_ZH_TW;
}
static unsigned capacity(int slot) {
    return (slot + 1) * 16u;
}
static unsigned disk_bytes(int slot) {
    return 22528u + (capacity(slot) << 20);
}
static void digits(uint16_t* s, int slot) {
    unsigned v = capacity(slot), t = 0;
    while (v >= 10) {
        v -= 10;
        t++;
    }
    s[0] = '0' + t;
    s[1] = '0' + v;
}
static int choose(int chinese, int current_slot) {
    /* Esc always selects the final button. Never assign a write action there. */
    const uint16_t *cancel = PN_LABEL("Cancel", "取消"), *next = PN_LABEL("Next", "下一档");
    if (current_slot + 1 >= (int)PN_DISK_COUNT)
        return stop(PN_LABEL("Already at the largest size.", "已是最大容量。"));
    int first = current_slot + 1, slot = first;
    for (;;) {
        uint16_t label[] = u"00 MiB";
        digits(label, slot);
        const uint16_t* body = current_slot < 0 ? PN_LABEL("New disk size", "选择新盘容量")
                                                : PN_LABEL("Grow disk to", "选择扩容后的容量");
        int a = ask(body, label, next, cancel);
        if (a == 2) {
            if (++slot >= (int)PN_DISK_COUNT)
                slot = first;
            continue;
        }
        if (a != 1)
            return -1;
        uint16_t en[] = u"00 MiB. Keep the original as backup.pnsc.tns?";
        uint16_t zh[] = u"扩到 00 MiB？旧盘保留为 backup.pnsc.tns。";
        uint16_t newen[] = u"Create a 00 MiB disk beside the launcher?";
        uint16_t newzh[] = u"在启动器旁创建 00 MiB 虚拟盘？";
        digits(en, slot);
        digits(zh + 3, slot);
        digits(newen + 9, slot);
        digits(newzh + 8, slot);
        a = ask(current_slot < 0 ? (chinese ? newzh : newen) : (chinese ? zh : en),
                PN_LABEL("Back", "返回"),
                current_slot < 0 ? PN_LABEL("Create", "创建") : PN_LABEL("Grow", "扩容"), cancel);
        if (a == 2)
            return slot;
        if (a != 1)
            return -1;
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
int pn_disk_tail(PN_FILE* f) {
    uint8_t last;
    return !pn_fseek(f, PN_SETUP_BYTES - 1, 0) && read_all(f, &last, 1) && at_end(f);
}
static int expand(PN_FILE* input, PN_FILE* output, int slot, uint8_t* buf,
                  struct pn_disk_progress* ui) {
    unsigned written = 0;
    for (unsigned run = pn_first[slot]; run < pn_first[slot + 1]; run++) {
        unsigned index = pn_runs[run].index, left = pn_runs[run].count * 2048u;
        if (index < 2)
            memset(buf, index ? 255 : 0, CHUNK);
        else if (pn_fseek(input, PN_BASE_BYTES + 2048u * (index - 2), 0))
            return 0;
        while (left) {
            unsigned n = left > CHUNK ? CHUNK : left;
            if (index >= 2 && !read_all(input, buf, n))
                return 0;
            if (pn_fwrite(buf, 1, n, output) != n || pn_ferror(output))
                return 0;
            left -= n;
            written += n;
            ui->draw(ui, 1, written);
        }
    }
    return 1;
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
static int create(const char* path, int slot, uint32_t bytes, uint8_t* buf, int chinese,
                  struct pn_disk_progress* ui) {
    PN_FILE* input = pn_fopen(path, "rb");
    if (!input || !read_all(input, buf, 128) || !equal(buf, pn_expected_header, 128) ||
        !pn_disk_tail(input)) {
        if (input)
            pn_fclose(input);
        return stop(
            PN_LABEL("Copy the full payload.pncz.tns first.", "请先传入完整版 payload.pncz.tns。"));
    }
    /* mkdir is our ownership boundary. Never reuse a partial file after a reset. */
    if (pn_mkdir(WORK, 0700)) {
        pn_fclose(input);
        return stop(PN_LABEL("Cannot start setup. Check phoe-DiskSetup in Documents.",
                             "无法开始创建。请检查我的文档中的 phoe-DiskSetup。"));
    }
    ui->buffer = buf;
    ui->size = CHUNK;
    ui->mib = 16u * (slot + 1);
    ui->draw(ui, 0, 0);
    PN_FILE* out = pn_fopen(PART, "wb");
    int ok = out && expand(input, out, slot, buf, ui);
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
    return stop(PN_LABEL("Disk creation failed. Check storage and the payload.",
                         "创建虚拟盘失败。请检查空间和安装文件。"));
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
    if (read_all(f, buf, full ? 2048 : 24)) {
        for (int i = 0; i < (int)PN_DISK_COUNT; i++) {
            if (!equal(buf + 20, pn_disk_id[i] + 16, 4))
                continue;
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
    char backup[128];
    if (!beside(ui->live, host, "disk.pnsc.tns") || !beside(backup, host, "backup.pnsc.tns"))
        return stop(u"Move the launcher to a shorter path.");
    ui->legacy = 0;
    int slot = identify(ui->live, scratch, 0);
    if (slot >= 0 && absent(LEGACY))
        return slot;
    if (slot == -1) {
        slot = identify(LEGACY, scratch, 0);
        if (slot >= 0) {
            ui->legacy = 1;
            memcpy(ui->live, LEGACY, sizeof(LEGACY));
            return slot;
        }
    }
    int chinese = language();
    if (slot >= 0)
        return stop(PN_LABEL("Two disks found. Move disk.pnsc.tns aside first.",
                             "发现两个虚拟盘。请先移走 disk.pnsc.tns。"));
    if (slot != -1)
        return stop(
            PN_LABEL("Cannot read the disk. Nothing changed.", "无法读取虚拟盘，已保留原文件。"));
    if (!absent(backup)) {
        int action =
            ask(PN_LABEL("Found backup.pnsc.tns.", "发现备份盘 backup.pnsc.tns。"),
                PN_LABEL("Restore", "恢复"), PN_LABEL("New", "新建"), PN_LABEL("Cancel", "取消"));
        if (action == 1) {
            slot = identify(backup, scratch, 1);
            if (slot >= 0 && absent(ui->live) && absent(LEGACY) && !pn_rename(backup, ui->live))
                return slot;
            return stop(PN_LABEL("Cannot restore disk.", "无法恢复备份盘。"));
        }
        if (action != 2)
            return -1;
    }
    slot = choose(chinese, -1);
    if (slot < 0)
        return -1;
    unsigned bytes = disk_bytes(slot);
    if (pnnest_disk_space31(host, bytes))
        return stop(PN_LABEL("Check free space or choose a smaller disk.",
                             "请检查剩余空间，或选择较小的虚拟盘。"));
    uint8_t* buf = pn_malloc(CHUNK);
    if (!buf)
        return stop(PN_LABEL("Close documents and retry.", "请关闭文档后重试。"));
    int result = create(path, slot, bytes, buf, chinese, ui);
    pn_free(buf);
    return result;
}
struct transfer {
    PN_FILE *in, *out;
    unsigned bytes, crc;
    struct pn_disk_progress* ui;
};
static int read_at(void* owner, uint32_t at, uint32_t n, uint8_t* data) {
    struct transfer* t = owner;
    return !pn_fseek(t->in, at * 2048u, 0) && read_all(t->in, data, n * 2048u);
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
    if (ok && absent(backup) && (!ui->legacy || absent(live)) && !pn_rename(ui->live, backup)) {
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
void pn_disk_manage(int slot, uint8_t* scratch, const struct pnnest_handoff* host,
                    struct pn_disk_progress* ui) {
    int chinese = language();
    char live[128], backup[128];
    if (!beside(live, host, "disk.pnsc.tns") || !beside(backup, host, "backup.pnsc.tns"))
        return;
    const uint16_t* cancel = PN_LABEL("Cancel", "取消");
    uint16_t old[] = u"00 MiB    /phoe-os.pnsc", local[] = u"00 MiB    disk.pnsc.tns";
    uint16_t* title = ui->legacy ? old : local;
    digits(title, slot);
    int a = ask(title, PN_LABEL("Grow", "扩容"), PN_LABEL("Manage", "管理"), cancel);
    int dst = -1;
    if (a == 1) {
        dst = choose(chinese, slot);
        if (dst < 0)
            return;
    } else if (a == 2) {
        int b = ask(title,
                    ui->legacy ? PN_LABEL("Move here", "移到启动器旁")
                               : PN_LABEL("To root", "移回根目录"),
                    PN_LABEL("Archive", "归档"), cancel);
        if (b != 1 && b != 2)
            return;
        a = b + 1;
        if (ask(a == 2 ? PN_LABEL("Move the disk?", "确定移动虚拟盘？")
                       : PN_LABEL("Rename to backup.pnsc.tns?", "归档为 backup.pnsc.tns？"),
                PN_LABEL("Back", "返回"), PN_LABEL("Confirm", "确定"), cancel) != 2)
            return;
    } else
        return;
    if (identify(ui->live, scratch, 1) != slot) {
        stop(PN_LABEL("Check disk file.", "请检查虚拟盘文件。"));
        return;
    }
    if (a == 2) {
        const char* target = ui->legacy ? live : LEGACY;
        if (!absent(target) || pn_rename(ui->live, target))
            stop(PN_LABEL("Could not move disk.", "无法移动虚拟盘。"));
        else
            stop(PN_LABEL("Disk moved. Open the launcher again.", "已移动。请重新打开启动器。"));
        return;
    }
    if (!absent(backup)) {
        stop(PN_LABEL("Move backup.pnsc.tns aside first.", "请先移走 backup.pnsc.tns。"));
        return;
    }
    if (a == 1 && pnnest_disk_space31(host, disk_bytes(dst))) {
        stop(PN_LABEL("Not enough space for both disks. Use the PC tool.",
                      "空间不足以保留两份盘。请用电脑扩容。"));
        return;
    }
    struct pnnm_work* w = pn_malloc(sizeof(*w));
    if (!w) {
        stop(PN_LABEL("Close documents and retry.", "请关闭文档后重试。"));
        return;
    }
    int rc = pnnm_check(w, pn_disk_id[slot], native_scan);
    pn_free(w);
    if (rc) {
        stop(PN_LABEL("Check pending Nest transfers before continuing.",
                      "请先检查 Nest 待处理的文件。"));
        return;
    }
    if (a == 3) {
        if (pn_rename(ui->live, backup))
            stop(PN_LABEL("Could not archive disk.", "无法归档。"));
        else
            stop(PN_LABEL("Archived as backup.pnsc.tns.", "已归档为 backup.pnsc.tns。"));
        return;
    }
    int result = resize_disk(slot, dst, backup, live, ui);
    if (result == 1)
        stop(PN_LABEL("Disk expanded. Original saved as backup.pnsc.tns.",
                      "已扩容。原盘保留为 backup.pnsc.tns。"));
    else if (result < 0)
        stop(PN_LABEL("Original in backup.pnsc.tns. Reopen to restore.",
                      "原盘在 backup.pnsc.tns。请重新打开启动器恢复。"));
    else
        stop(PN_LABEL("Could not expand. Original unchanged.", "扩容未完成，原盘未改动。"));
}
