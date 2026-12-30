/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_PACKAGE_H
#define PN_BOOT_PACKAGE_H
#include <stdint.h>
struct pn_disk_progress;
struct pn_os_info {
    uint32_t os_id, resource_bytes, resource_mask, disk_offset, disk_bytes;
    char label[28];
};
/* PNRT has a separate directory for residents and guests. This cache
 * exists only during OS discovery. No physical offsets survive the menu. */
#define PN_RUNTIME_SLOTS 96u
struct pn_runtime_profile {
    uint32_t family;
    uint8_t identity[32];
    char label[28];
};
enum pn_catalog_issue {
    PN_CATALOG_OK,
    PN_CATALOG_PATH,
    PN_CATALOG_HOST,
    PN_CATALOG_GUEST,
    PN_CATALOG_MISMATCH,
    PN_CATALOG_OS_DIR
};
struct pn_os_catalog {
    struct pn_runtime_profile profiles[PN_RUNTIME_SLOTS];
    uint32_t ids[PN_RUNTIME_SLOTS];
    unsigned count, sparse, modular;
    uint32_t missing[PN_RUNTIME_SLOTS / 32];
    enum pn_catalog_issue issue;
};
int pn_catalog_read(struct pn_os_catalog*, const char* dir, const struct pn_disk_progress*);
int pn_catalog_probe(struct pn_os_catalog*, const char* path, struct pn_os_info* info);
#ifdef PN_RESIDENT_SWITCH
int pn_switch_probe(const struct pn_disk_progress*, unsigned);
#endif
int pn_os_probe(const char* path, const struct pn_disk_progress* ui, struct pn_os_info* info);
unsigned pn_boot_length(struct pn_disk_progress* ui);
int pn_check_boot(struct pn_disk_progress* ui, const char* path, uint8_t* scratch64k);
int pn_read_boot(struct pn_disk_progress* ui, uint8_t* dst, uint32_t size);
int pn_read_boot_scatter(struct pn_disk_progress* ui, void* owner,
                         uint8_t* (*map)(void*, unsigned, unsigned*), unsigned size);
#endif
