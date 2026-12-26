/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_PACKAGE_H
#define PN_BOOT_PACKAGE_H
#include <stdint.h>
struct pn_disk_progress;
struct pn_os_info {
    uint32_t os_id, resource_bytes, resource_mask, disk_offset, disk_bytes;
    char label[28];
};
int pn_os_probe(const char* path, int cx, struct pn_os_info* info);
unsigned pn_boot_length(struct pn_disk_progress* ui);
int pn_read_boot(struct pn_disk_progress* ui, uint8_t* dst, uint32_t size);
int pn_read_boot_scatter(struct pn_disk_progress* ui, void* owner,
                         uint8_t* (*map)(void*, unsigned, unsigned*), unsigned size);
#endif
