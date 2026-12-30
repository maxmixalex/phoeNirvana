/* SPDX-License-Identifier: MIT */
#ifndef PN_SWITCH_H
#define PN_SWITCH_H
#include "disk_setup.h"

struct pn_switch_plan {
    unsigned bytes, slot;
    uint32_t instance, os, product, sparse;
    char disk[128], payload[128];
};
typedef uint8_t* (*pn_switch_map)(void*, unsigned, unsigned*);
/* Storage is owned by the caller until discard or handoff. No retained
 * pointer into a menu, guest stack, file descriptor or mounted volume. */
int pn_switch_stage(struct pn_disk_progress*, void*, pn_switch_map, unsigned,
                    struct pn_switch_plan*);
int pn_switch_recheck(struct pn_disk_progress*, const struct pn_switch_plan*);
/* An in-memory snapshot of the records visible at cold launch. It cannot
 * register a disk. The caller owns this RAM only for the current boot. */
#define PN_SWITCH_ROWS 32u
struct pn_switch_choice {
    uint32_t instance, os;
    char record[PN_DISK_STEM + 1], label[60], payload[128];
};
struct pn_switch_choices {
    uint32_t product, count;
    char boot[128];
    struct pn_switch_choice rows[PN_SWITCH_ROWS];
};
int pn_switch_pick(struct pn_disk_progress*, const struct pn_switch_choices*, uint32_t running);
/* All operations use the native zero-success convention. The first two
 * may cancel. No old-volume teardown runs from this callback set. */
struct pn_switch_settlement {
    int (*close_documents)(void*);
    int (*finish_nest)(void*);
    int (*flush_volume)(void*);
};
int pn_switch_settle(struct pn_disk_progress*, struct pn_switch_plan*,
                     const struct pn_switch_settlement*, void*);
#endif
