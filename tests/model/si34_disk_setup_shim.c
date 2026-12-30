/* SPDX-License-Identifier: MIT
 * Production Boot Manager with ordinary file I/O and scripted user choices. */
#define main legacy_main
#define pn_fwrite host_write
#define pn_rename host_rename
#include "si34_promote_file_shim.c"
#undef main
#undef pn_fwrite
#undef pn_rename
#include "pn_nest.h"
#include "pn_nest_handoff.h"
#include "disk_family.h"
#include "pn_nest_rel31_scan.h"
#include "disk_setup.h"
#include "boot_package.h"
#include "../../legacy/CM24/source/boot/include/pn_platform_identity.h"
#include <dirent.h>
#include <fcntl.h>
int pnnest_rel31_scan(const char* directory, pnnest_rel31_visit visit, void* owner) {
    if (!strcmp(directory, "A:\\"))
        return visit(owner, "documents", 2, 0);
    if (strncmp(directory, "A:\\documents", 12) || strstr(directory, ".."))
        abort();
    char local[256], folder[4096];
    size_t n = strlen(directory + 2);
    if (n >= sizeof(local))
        abort();
    for (size_t i = 0; i <= n; i++)
        local[i] = directory[2 + i] == '\\' ? '/' : directory[2 + i];
    path(folder, local);
    DIR* d = opendir(folder);
    if (!d)
        return -1;
    struct dirent* e;
    int rc = 0;
    while (!rc && (e = readdir(d))) {
        struct stat st;
        if (fstatat(dirfd(d), e->d_name, &st, AT_SYMLINK_NOFOLLOW))
            rc = -1;
        else
            rc = visit(owner, e->d_name,
                       S_ISDIR(st.st_mode)   ? 2
                       : S_ISREG(st.st_mode) ? 1
                                             : 3,
                       (uint32_t)st.st_size);
    }
    return closedir(d) ? -1 : rc;
}
int pn_fseek(FILE* f, long at, int origin) {
    return fseek(f, at, origin);
}
int pn_file_size(const char* p) {
    char file[4096];
    struct stat st;
    path(file, p);
    return stat(file, &st) ? -1 : (int)st.st_size;
}
int pn_shrink_file(const char* p, unsigned before, unsigned after) {
    char file[4096];
    path(file, p);
    int size = pn_file_size(p);
    const char* cut = getenv("PN_CUT");
    if (getenv("PN_NO_TRUNCATE") || after > before || (size != (int)before && size != (int)after))
        return -1;
    int fd = open(file, O_RDWR);
    if (fd < 0)
        return -1;
    int rc = ftruncate(fd, after);
    if (close(fd))
        return -1;
    if (!rc && cut && !strcmp(cut, "trim") && strstr(p, "/trimming."))
        _Exit(102);
    return rc;
}
int pn_unlink(const char* p) {
    char file[4096];
    path(file, p);
    return unlink(file);
}
int pnnest_disk_space31(const struct pnnest_handoff* r, uint32_t bytes) {
    if (!r || !bytes)
        abort();
    const char* cap = getenv("PN_STOCK_BYTES");
    return !strcmp(fault, "full") || (cap && bytes > strtoul(cap, NULL, 10)) ? PNNEST_NO_SPACE : 0;
}
/* Exercise the actual transaction with process cuts at file boundaries. */
static uint32_t bytes_written, start_bytes, write_calls;
uint32_t pn_fwrite(const void* p, uint32_t a, uint32_t b, FILE* f) {
    const char* cap = getenv("PN_FAIL_WRITE_AFTER");
    if (cap && bytes_written + a * b > strtoul(cap, NULL, 10))
        return 0;
    const char* cut = getenv("PN_CUT");
    if (cut && a * b >= 16 &&
        ((!strcmp(cut, "torn-plan") && strstr(active, "/pack.pnvd.tns")) ||
         (!strcmp(cut, "torn-redo") && strstr(active, "/pack.pnvd.tns") && bytes_written > 280000 &&
          a * b > 2048) ||
         (!strcmp(cut, "torn-block") && strstr(active, "/packing.pnvd.tns") && a * b > 4096) ||
         (!strcmp(cut, "torn-map") && strstr(active, "/packing.pnvd.tns") && ftell(f) == 24576))) {
        fwrite(p, 1, a * b / 2, f);
        fflush(f);
        _Exit(103);
    }
    uint32_t n = host_write(p, a, b, f);
    bytes_written += n * a;
    ++write_calls;
    if (cut && !strcmp(cut, "redo") && strstr(active, "/pack.pnvd.tns") && bytes_written > 160000) {
        fflush(f);
        _Exit(99);
    }
    if (cut && !strcmp(cut, "pack-write") && strstr(active, "/packing.pnvd.tns")) {
        fflush(f);
        _Exit(100);
    }
    if (cut && !strcmp(cut, "mid-update") && strstr(active, "/updating.pnvd.tns")) {
        fflush(f);
        _Exit(96);
    }
    return n;
}
int pn_rename(const char* src, const char* dst) {
    const char* cut = getenv("PN_CUT");
    if (cut && !strcmp(cut, "before-commit") && strstr(dst, "/updating.pnvd.tns"))
        _Exit(95);
    int rc = host_rename(src, dst);
    if (!rc && cut) {
        if (!strcmp(cut, "packing") && strstr(dst, "/packing.pnvd.tns"))
            _Exit(98);
        if (!strcmp(cut, "packed") && strstr(dst, "/trimming.pnvd.tns"))
            _Exit(101);
        if (!strcmp(cut, "rollback") && strstr(dst, "/rollback.pnvd.tns"))
            _Exit(91);
        if (!strcmp(cut, "publish") && strstr(src, "/partial.pnvd.tns"))
            _Exit(92);
        if (!strcmp(cut, "ready") && strstr(dst, "/updating.pnvd.tns"))
            _Exit(93);
        if (!strcmp(cut, "updated") && strstr(src, "/updating.pnvd.tns"))
            _Exit(94);
        if (!strcmp(cut, "expanding") && strstr(dst, "/expanding.pnvd.tns"))
            _Exit(97);
    }
    return rc;
}
#ifdef PN_REAL_PACKAGE
void pn_image_progress(struct pn_disk_progress* ui, unsigned loaded, unsigned total) {
    if (!ui || loaded > total)
        abort();
}
#else
int pn_check_boot(struct pn_disk_progress* ui, const char* file, uint8_t* scratch64k) {
    if (!scratch64k || strcmp(ui->payload, file))
        abort();
    return !strcmp(fault, "invalid-boot") ? -51 : 0;
}
/* Test OS metadata precedes the same PNFILES1 section used on device. */
int pn_catalog_read(struct pn_os_catalog* index, const char* dir,
                    const struct pn_disk_progress* ui) {
    (void)dir;
    index->sparse = 1;
    index->ids[0] = ui->cx;
    return 1;
}
int pn_os_probe(const char* path, const struct pn_disk_progress* ui, struct pn_os_info* info) {
    struct pn_os_catalog index;
    pn_catalog_read(&index, NULL, ui);
    return pn_catalog_probe(&index, path, info);
}
int pn_catalog_probe(struct pn_os_catalog* index, const char* p, struct pn_os_info* info) {
    unsigned cx = index->ids[0];
    FILE* f = pn_fopen(p, "rb");
    if (!f)
        return 0;
    uint32_t h[5];
    int ok = fread(h, 1, sizeof(h), f) == sizeof(h);
    if (fclose(f) || !ok || h[0] != (uint32_t)cx)
        return 0;
    memset(info, 0, sizeof(*info));
    info->os_id = h[1];
    info->resource_mask = h[2];
    info->resource_bytes = h[3];
    info->disk_offset = sizeof(h);
    info->disk_bytes = h[4];
    snprintf(info->label, sizeof(info->label), "6.4.0.%u %s", h[1], cx ? "Non-CAS" : "CAS");
    return 1;
}
#endif
static const char* buttons;
static int menu(struct pn_disk_progress* ui, const char* title, const char* detail,
                const char* const* items, unsigned count) {
    if (!ui || !title || !detail ||
        count > ((ui->mode == PN_MENU_SYSTEMS || ui->mode == PN_MENU_PICK_SYSTEM) ? PN_RUNTIME_SLOTS
                                                                                  : 33u) ||
        irq_mask != 7)
        abort();
    if (getenv("PN_TRACE")) {
        fprintf(stderr, "%s | %s | %s | %u | %u\n", title, detail, buttons, ui->cursor,
                ui->countdown);
        if (ui->mode == PN_MENU_BOOT) {
            if (!ui->missing_os || ui->missing_os[count - 1])
                abort();
            for (unsigned i = 0; i < count; ++i)
                if (ui->missing_os[i])
                    fprintf(stderr, "MISSING %s | %s\n", items[i], ui->missing_os[i]);
        } else if (ui->missing_os)
            abort();
        if (ui->mode == PN_MENU_SYSTEMS)
            for (unsigned i = 0; i < count; ++i)
                fprintf(stderr, "OS %s\n", items[i]);
        if (ui->mode == PN_MENU_INFO)
            for (unsigned i = 0; i + 1 < count; i += 2)
                fprintf(stderr, "INFO %s = %s\n", items[i], items[i + 1]);
    }
    if (ui->mode == PN_MENU_BUSY) {
        if (count || items)
            abort();
        return 0;
    }
    if (!*buttons)
        return -1;
    if (*buttons == 'x') {
        buttons++;
        return -1;
    }
    if (!count && ui->mode != PN_MENU_SYSTEMS) {
        if (!ui->edit_name)
            abort();
        const char* end = strchr(buttons, ';');
        if (!end) {
            if (*buttons == '0') {
                buttons++;
                return 0;
            }
            abort();
        }
        if (end - buttons > PN_DISK_STEM)
            abort();
        memcpy(ui->edit_name, buttons, end - buttons);
        ui->edit_name[end - buttons] = 0;
        buttons = end + 1;
        return 1;
    }
    for (unsigned i = 0; i < count; i++)
        if (!items || !items[i] || !*items[i])
            abort();
    if (ui->mode == PN_MENU_BOOT) {
        if (strcmp(items[count - 1], "Create New Boot Record...") || ui->cursor >= count)
            abort();
        if (*buttons == '!') {
            buttons++;
            return ui->countdown ? (int)ui->cursor + 1 : -1;
        }
        if (*buttons == 'm') {
            buttons++;
            return PN_MENU_OPTIONS;
        }
        if (*buttons == 'g') {
            buttons++;
            return PN_MENU_GLOBAL;
        }
    }
    if (*buttons == '[') {
        const char* end = strchr(++buttons, ']');
        if (!end)
            abort();
        for (unsigned i = 0; i < count; i++)
            if (!strncmp(items[i], buttons, end - buttons)) {
                buttons = end + 1;
                if (*buttons == 'm' && ui->mode == PN_MENU_BOOT) {
                    ui->cursor = i;
                    buttons++;
                    return PN_MENU_OPTIONS;
                }
                return i + 1;
            }
        abort();
    }
    unsigned choice = *buttons++ - '0';
    if (choice > count)
        abort();
    return choice;
}
static void draw(struct pn_disk_progress* ui, unsigned phase, unsigned bytes) {
    if (!ui->buffer || !ui->size || phase > 3 || bytes > ui->total_bytes)
        abort();
    if (getenv("PN_TRACE") && phase == 0) {
        start_bytes = bytes_written;
        write_calls = 0;
        fprintf(stderr, "progress_bytes=%u\n", ui->total_bytes);
    }
    if (getenv("PN_TRACE") && phase == 3)
        fprintf(stderr, "setup_writes=%u setup_bytes=%u\n", write_calls,
                bytes_written - start_bytes);
}
int main(int argc, char** argv) {
    if (argc != 4)
        return 2;
    root = argv[1];
    fault = argv[2];
    buttons = argv[3];
    uint8_t buf[8192];
    struct pn_disk_progress ui = {.draw = draw, .menu = menu};
    ui.cx = !strcmp(fault, "cx") || !strcmp(fault, "cx-cas");
    ui.product = !strcmp(fault, "cx-cas") ? PN_BOARD_CX_CAS
                 : !strcmp(fault, "cm")   ? PN_BOARD_CM
                 : ui.cx                  ? PN_BOARD_CX
                                          : PN_BOARD_CM_CAS;
    struct pnnest_handoff host = {.launcher_queue = "A:\\documents\\nest\\"};
    int slot = pn_disk_select(NULL, buf, &host, &ui);
    if (slot >= 0) {
#ifdef PN_REAL_PACKAGE
        unsigned bytes = pn_boot_length(&ui);
        uint8_t* image = malloc(bytes);
        if (!image || pn_read_boot(&ui, image, bytes) || memcmp(image, "PNCZ", 4))
            abort();
        free(image);
#endif
        if (!strstr(ui.live, ui.disk_name) || !strstr(ui.live, "/disk.pnvd.tns") || !ui.instance_id)
            abort();
        if (strcmp(fault, "rejected") && !pn_disk_remember(&ui))
            abort();
        if (getenv("PN_TRACE"))
            fprintf(stderr, "%s %s %u\n", ui.live, ui.payload, ui.instance_id);
    }
    if (irq_mask != 7 || *buttons)
        abort();
    if (getenv("PN_WRITE_COUNT"))
        fprintf(stderr, "written=%u\n", bytes_written);
    printf("%d\n", slot);
    return 0;
}
