/* SPDX-License-Identifier: MIT
 * Run the production installer against host regular files using the same
 * public SDK boundary as the older ordinary-file promotion tests. */
#define main legacy_main
#include "si34_promote_file_shim.c"
#undef main
#include "pn_nest.h"
#include "pn_nest_handoff.h"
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
    int slot = pn_disk_select("/payload.pncz.tns", buf, &host, &ui);
    if (slot >= 0 && ui.created && pn_boot_menu(slot, &ui) != 1)
        slot = -1;
    if (irq_mask != 7 || *buttons)
        abort();
    printf("%d\n", slot);
    return 0;
}
