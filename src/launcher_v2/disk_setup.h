/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_SETUP_H
#define PN_DISK_SETUP_H
#include <stdint.h>
struct pnnest_handoff;
struct pnla_ops;
struct pn_disk_progress {
    void (*draw)(struct pn_disk_progress*, unsigned phase, unsigned bytes);
    void* owner;
    const struct pnla_ops* ops;
    uint8_t* buffer;
    unsigned size, mib;
    char live[128];
    int legacy;
};
int pn_disk_select(const char*, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
void pn_disk_manage(int, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
int pn_disk_tail(void*);
#endif
