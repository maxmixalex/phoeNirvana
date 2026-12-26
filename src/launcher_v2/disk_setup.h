/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_SETUP_H
#define PN_DISK_SETUP_H
#include <stdint.h>
struct pnnest_handoff;
struct pnla_ops;
struct pn_disk_progress {
    void (*draw)(struct pn_disk_progress*, unsigned phase, unsigned bytes);
    /* Return 1..count for a choice, 0 for Back, -1 for On or display failure. */
    int (*menu)(struct pn_disk_progress*, const char* title, const char* detail,
                const char* const* items, unsigned count);
    void* owner;
    const struct pnla_ops* ops;
    uint8_t* buffer;
    unsigned size, mib;
    char live[128];
    int growing, destination, can_back, created;
};
int pn_disk_select(const char*, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
int pn_boot_menu(int, struct pn_disk_progress*);
void pn_disk_manage(int, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
int pn_disk_tail(void*);
#endif
