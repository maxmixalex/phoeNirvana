/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_SETUP_H
#define PN_DISK_SETUP_H
#include <stdint.h>
#define PN_DISK_STEM 24u
#define PN_DISK_FILE 40u
struct pnnest_handoff;
struct pnla_ops;
struct pn_disk_progress {
    void (*draw)(struct pn_disk_progress*, unsigned phase, unsigned bytes);
    /* Return 1..count for a choice, 0 for Back, -1 for On or display failure.
     * For count == 0 edit the stem in edit_name, returning 1 to accept. */
    int (*menu)(struct pn_disk_progress*, const char* title, const char* detail,
                const char* const* items, unsigned count);
    void* owner;
    const struct pnla_ops* ops;
    uint8_t* buffer;
    unsigned size, mib;
    char live[128], payload[128], disk_name[PN_DISK_FILE];
    char* edit_name;
    int growing, can_back, force_menu;
    int remember;
    /* Set by the launcher from the host hardware before entering the menu.
     * Never inferred from a filename, volume, preferences or payload. */
    int cx;
};
/* Returns the selected capacity slot and the exact sibling paths, or -1 on Exit. */
int pn_disk_select(const char*, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
/* Call only after validating the selected payload, before the boot handoff. */
int pn_disk_remember(struct pn_disk_progress*);
/* At the end of the CM stream accept the paired full/slim lengths or the
 * original CM dictionary. After the CX stream only a full trailer is valid. */
int pn_disk_tail(void*, unsigned base);
#endif
