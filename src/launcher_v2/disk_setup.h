/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_SETUP_H
#define PN_DISK_SETUP_H
#include <stdint.h>
#define PN_DISK_STEM 24u
#define PN_DISK_FILE 40u
struct pnnest_handoff;
struct pnla_ops;
enum pn_menu_mode {
    PN_MENU_LIST,
    PN_MENU_BOOT,
    PN_MENU_CONFIRM,
    PN_MENU_INFO,
    PN_MENU_SYSTEMS,
    PN_MENU_BUSY,
    PN_MENU_PICK_SYSTEM
};
enum pn_menu_action { PN_MENU_OPTIONS = -2, PN_MENU_GLOBAL = -3 };
enum pn_disk_operation {
    PN_CREATE,
    PN_EXPAND,
    PN_CLONE,
    PN_INSTALL,
    PN_CREATE_SPARSE,
    PN_RECLAIM,
    PN_CONVERT,
    PN_RAISE_LIMIT,
    PN_SWITCH_LOAD
};
struct pn_disk_progress {
    void (*draw)(struct pn_disk_progress*, unsigned phase, unsigned bytes);
    /* In PN_MENU_INFO items are alternating labels and values.
     * PN_MENU_SYSTEMS is a read-only list, possibly empty.
     * PN_MENU_PICK_SYSTEM uses the same rows with selection enabled. PN_MENU_BUSY
     * publishes the supplied title and path, without polling for input.
     * Return 1..count for a choice, 0 for Back, -1 for On or display failure.
     * For PN_MENU_LIST with count == 0 edit the stem in edit_name, returning 1 to accept. */
    int (*menu)(struct pn_disk_progress*, const char* title, const char* detail,
                const char* const* items, unsigned count);
    void* owner;
    const struct pnla_ops* ops;
    uint8_t* buffer;
    unsigned size, total_bytes;
    char live[128], payload[128], disk_name[PN_DISK_FILE];
    char* edit_name;
    enum pn_disk_operation operation;
    /* Only the stock invocation owns the writable Boot Manager actions. */
    int read_only, force_menu;
    int remember;
    uint32_t instance_id, os_id;
    char prefs[128];
    unsigned mode, cursor, countdown;
    /* Set by the launcher from the host hardware before entering the menu.
     * Never inferred from a filename, volume, preferences or payload. */
    int cx;
    /* PN_BOARD_* from the running stock ABI. The storage model (cx)
     * and the product edition are separate properties. */
    uint32_t product;
    const char *model, *stock_version;
    unsigned ram_mib;
    /* Optional lazy identity capture for the About page only. */
    void (*describe)(struct pn_disk_progress*);
    unsigned sparse;
    /* PN_MENU_BOOT only. Parallel labels for known systems without a PNOS.
     * A bootable row and the final Create row both have a null entry. */
    const char* const* missing_os;
#ifdef PN_RESIDENT_SWITCH
    struct pn_switch_choices* switch_choices;
#endif
};
/* Returns the selected capacity slot and the resolved instance and PNOS paths,
 * or -1 on Exit. */
int pn_disk_select(const char*, uint8_t*, const struct pnnest_handoff*, struct pn_disk_progress*);
/* Call only after validating the selected payload, before the boot handoff. */
int pn_disk_remember(struct pn_disk_progress*);
#ifdef PN_UNIFIED
/* Copy words 0..13 of a valid retained PNST record. Return 0 if unavailable. */
int pn_last_boot_words(unsigned int words[14]);
#endif
#endif
