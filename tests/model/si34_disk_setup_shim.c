/* SPDX-License-Identifier: MIT
 * Run the production installer against host regular files using the same
 * public SDK boundary as the older ordinary-file promotion tests. */
#define main legacy_main
#include "si34_promote_file_shim.c"
#undef main
#include "pn_nest.h"
#include "pn_nest_handoff.h"
#include "disk_family.h"
#include "pn_nest_rel31_scan.h"
#include <dirent.h>
/* Use actual sibling names. Do not enumerate the entire work tree. */
int pnnest_rel31_scan(const char* directory, pnnest_rel31_visit visit, void* owner) {
    if (!strcmp(directory, "A:\\"))
        return visit(owner, "documents", 2, 0);
    if (strcmp(directory, "A:\\documents"))
        abort();
    if (!strcmp(fault, "no-scan"))
        abort();
    char folder[4096];
    path(folder, "/documents");
    DIR* d = opendir(folder);
    if (!d)
        return -1;
    struct dirent* e;
    int rc = 0;
    while (!rc && (e = readdir(d))) {
        if (e->d_type == DT_REG)
            rc = visit(owner, e->d_name, 1, 0);
    }
    return closedir(d) ? -1 : rc;
}
static const char* buttons;
int pn_fseek(FILE* f, long at, int origin) {
    return fseek(f, at, origin);
}
int pn_unlink(const char* p) {
    char file[4096];
    path(file, p);
    return unlink(file);
}
int pnnest_disk_space31(const struct pnnest_handoff* r, uint32_t bytes) {
    if (!r || !bytes)
        abort();
    return !strcmp(fault, "full") ? PNNEST_NO_SPACE : 0;
}
#include "disk_setup.h"
static int menu(struct pn_disk_progress* ui, const char* title, const char* detail,
                const char* const* items, unsigned count) {
    if (!ui || !title || !detail || count > 6 || irq_mask != 7)
        abort();
    if (!count) {
        if (!ui->edit_name || !*buttons)
            abort();
        const char* end = strchr(buttons, ';');
        if (!end) {
            if (*buttons == '0' || *buttons == '9')
                return *buttons++ == '0' ? 0 : -1;
            abort();
        }
        if (end - buttons > PN_DISK_STEM)
            abort();
        memcpy(ui->edit_name, buttons, end - buttons);
        ui->edit_name[end - buttons] = 0;
        buttons = end + 1;
        return 1;
    }
    if (!items)
        abort();
    for (unsigned i = 0; i < count; i++)
        if (!items[i] || !items[i][0])
            abort();
    if (!strcmp(title, "Disk Status"))
        return 1;
    if (!*buttons)
        return -1;
    if (*buttons == '[') {
        const char* end = strchr(++buttons, ']');
        if (!end)
            abort();
        for (unsigned i = 0; i < count; i++) {
            if (strlen(items[i]) == (size_t)(end - buttons) &&
                !memcmp(items[i], buttons, end - buttons)) {
                buttons = end + 1;
                return i + 1;
            }
        }
        abort();
    }
    unsigned choice = *buttons++ - '0';
    if (choice == 9)
        return -1;
    if (choice > count)
        abort();
    return choice;
}
static void draw(struct pn_disk_progress* ui, unsigned phase, unsigned bytes) {
    if (!ui->buffer || !ui->size || phase > 3 || bytes > ui->mib * 1048576u + 22528u)
        abort();
}
int main(int argc, char** argv) {
    if (argc != 4)
        return 2;
    root = argv[1];
    fault = argv[2];
    buttons = argv[3];
#ifdef PN_CX_BYTES
    if (!strcmp(fault, "tail")) {
        FILE* file = pn_fopen("/documents/payload.pncz.tns", "rb");
        if (!file)
            abort();
        unsigned base = !strcmp(buttons, "cm") ? PN_CM_BYTES : PN_BASE_BYTES;
        printf("%d\n", pn_disk_tail(file, base));
        return pn_fclose(file);
    }
#endif
    uint8_t buf[8192];
    struct pn_disk_progress ui = {.draw = draw, .menu = menu};
    ui.cx = !strcmp(fault, "cx");
    struct pnnest_handoff host = {.launcher_queue = "A:\\documents\\nest\\"};
    const char* source = PN_BASE_BYTES ? NULL : "/disk.pages";
    ui.force_menu = *buttons != 0;
    int slot = pn_disk_select(source, buf, &host, &ui);
    if (slot >= 0) {
        if (!strstr(ui.live, ui.disk_name) || !strncmp(ui.payload, ui.live, sizeof(ui.live)))
            abort();
        if (strcmp(fault, "rejected") && !pn_disk_remember(&ui))
            abort();
        if (!strcmp(fault, "show"))
            fprintf(stderr, "%s %s\n", ui.live, ui.payload);
    }
    if (irq_mask != 7 || *buttons)
        abort();
    printf("%d\n", slot);
    return 0;
}
