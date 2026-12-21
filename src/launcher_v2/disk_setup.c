/* SPDX-License-Identifier: MIT
 * Original-OS file operations only. An existing disk is never a write target.
 * The setup dictionary is outside the PNCZ stream and never enters guest RAM.
 */
#include "disk_family.h"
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

#define LIVE "/phoe-os.pnsc"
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
static int choose(int chinese) {
    /* OS 3.1 maps Esc to the LAST button. Never put Create there. */
    const uint16_t* cancel = PN_LABEL("Cancel", "取消");
    int group = ask(PN_LABEL("Choose a disk size (MiB).", "选择虚拟盘容量（MiB）。"), u"16 / 32",
                    u"48 / 64", cancel);
    if (group != 1 && group != 2)
        return -1;
    for (;;) {
        const uint16_t* body = PN_LABEL("Disk size", "虚拟盘容量");
        int n = group == 1 ? ask(body, u"16 MiB", u"32 MiB", cancel)
                           : ask(body, u"48 MiB", u"64 MiB", cancel);
        if (n != 1 && n != 2)
            return -1;
        int slot = (group - 1) * 2 + n - 1;
        uint16_t en[] = u"Create a 00 MiB disk? Wait until startup. Do not reset.";
        uint16_t zh[] = u"创建 00 MiB 虚拟盘？请勿复位。";
        uint16_t* digits = chinese ? zh + 3 : en + 9;
        digits[0] = u"16324864"[2 * slot];
        digits[1] = u"16324864"[2 * slot + 1];
        int confirmed =
            ask(chinese ? zh : en, PN_LABEL("Back", "返回"), PN_LABEL("Create", "创建"), cancel);
        if (confirmed == 2)
            return slot;
        if (confirmed != 1)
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
static PN_FILE* current(int* missing) {
    volatile int* err = pn_errno_addr();
    *err = 0;
    PN_FILE* file = pn_fopen(LIVE, "rb");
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
        PN_FILE* existing = current(&missing);
        if (existing)
            pn_fclose(existing);
        /* Stock REL rename rejects an existing destination. */
        if (missing && !pn_rename(PART, LIVE)) {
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
int pn_disk_select(const char* path, uint8_t* scratch, const struct pnnest_handoff* host,
                   struct pn_disk_progress* ui) {
    int missing;
    PN_FILE* f = current(&missing);
    if (f) {
        int ok = read_all(f, scratch, 24);
        if (!pn_fclose(f) && ok) {
            /* The normal preflight still checks UUID, format and exact length. */
            for (int i = 0; i < 4; i++)
                if (equal(scratch + 20, pn_disk_id[i] + 16, 4))
                    return i;
        }
    }
    unsigned lang = pm_current_language();
    int chinese = lang == PM_ZH_CN || lang == PM_ZH_TW;
    if (!missing)
        return stop(PN_LABEL("Cannot read the existing disk. Nothing changed.",
                             "原有虚拟盘无法读取，已保留原文件。"));
    int slot = choose(chinese);
    if (slot < 0)
        return -1;
    uint32_t bytes = 22528u + (slot + 1) * 16777216u;
    int rc = pnnest_disk_space31(host, bytes);
    if (rc == PNNEST_NO_SPACE)
        return stop(
            PN_LABEL("Not enough space. Choose a smaller disk.", "空间不足，请选择较小的虚拟盘。"));
    if (rc)
        return stop(PN_LABEL("Cannot check free space.", "无法读取剩余空间。"));
    uint8_t* buf = pn_malloc(CHUNK);
    if (!buf)
        return stop(PN_LABEL("Close documents and retry.", "请关闭文档后重试。"));
    int result = create(path, slot, bytes, buf, chinese, ui);
    pn_free(buf);
    return result;
}
