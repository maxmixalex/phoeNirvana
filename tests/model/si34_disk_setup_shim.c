/* SPDX-License-Identifier: MIT
 * Run the production installer against host regular files using the same
 * public SDK boundary as the older ordinary-file promotion tests. */
#define main legacy_main
#include "si34_promote_file_shim.c"
#undef main
#include "pn_nest.h"
#include "pn_nest_handoff.h"
static const char* buttons;
static int button(void) {
    if (irq_mask || !*buttons)
        abort();
    return *buttons++ - '0';
}
int pn_choice2(int kind, const void* title, const void* body, const void* a, int one, const void* b,
               int two, const char** dlg) {
    if (kind || !title || !body || !a || !b || one != 1 || two != 2 || !dlg)
        abort();
    return button();
}
int pn_choice3(int kind, const void* title, const void* body, const void* a, int one, const void* b,
               int two, const void* c, int three, const char** dlg) {
    if (!c || three != 3)
        abort();
    return pn_choice2(kind, title, body, a, one, b, two, dlg);
}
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
    struct pn_disk_progress ui = {.draw = draw};
    struct pnnest_handoff host = {.launcher_queue = "A:\\documents\\nest\\"};
    int slot = pn_disk_select("/payload.pncz.tns", buf, &host, &ui);
    if (irq_mask != 7 || *buttons)
        abort();
    printf("%d\n", slot);
    return 0;
}
