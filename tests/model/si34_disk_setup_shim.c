/* SPDX-License-Identifier: MIT
 * Run the production installer against host regular files using the same
 * public SDK boundary as the older ordinary-file promotion tests. */
#define main legacy_main
#include "si34_promote_file_shim.c"
#undef main
#include "pn_nest.h"
#include "pn_nest_handoff.h"
#include "disk_family.h"
#if !PN_BASE_BYTES
#include "pn_nest_rel31_scan.h"
/* Test fixture contains only the live disk and no pending Nest requests. */
int pnnest_rel31_scan(const char* directory, pnnest_rel31_visit visit, void* owner) {
    if (!strcmp(directory, "A:\\"))
        return visit(owner, "documents", 2, 0);
    if (strcmp(directory, "A:\\documents"))
        abort();
    return visit(owner, "disk.pnsc.tns", 1, 0);
}
#endif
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
    if (!ui || !title || !detail || !items || !count || count > 5 || irq_mask != 7)
        abort();
    for (unsigned i = 0; i < count; i++)
        if (!items[i] || !items[i][0])
            abort();
    if (!strcmp(title, "Disk Status"))
        return 1;
    if (!*buttons)
        abort();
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
    uint8_t buf[8192];
    struct pn_disk_progress ui = {.draw = draw, .menu = menu};
    struct pnnest_handoff host = {.launcher_queue = "A:\\documents\\nest\\"};
    const char* source = PN_BASE_BYTES ? "/payload.pncz.tns" : "/disk.pages";
    int slot = pn_disk_select(source, buf, &host, &ui);
    if (slot >= 0 && (ui.created || *buttons)) {
        int choice = pn_boot_menu(slot, &ui);
#if !PN_BASE_BYTES
        if (choice == 2)
            pn_disk_manage(slot, buf, &host, &ui);
#endif
        if (choice != 1)
            slot = -1;
    }
    if (irq_mask != 7 || *buttons)
        abort();
    printf("%d\n", slot);
    return 0;
}
