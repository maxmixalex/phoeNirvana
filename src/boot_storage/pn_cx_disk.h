/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_DISK_H
#define PN_CX_DISK_H
#include <stdint.h>

/* Offsets in the packed private copy, never stock virtual addresses. */
struct pn_cx_binding {
    uint32_t bytes, identity, path;
    uint8_t initial[24];
};

/* Resolve the sibling disk and, when requested, its pn-<stem>\nest\ queue.
 * Both buffers are 128 bytes. Returns 1 on success. */
int pn_cx_disk_paths(char disk[128], char* queue, const char* launcher, const char* name);

/* Called once before memory protection. The launcher supplies a validated
 * PNST identity, its absolute native path and the chosen disk filename.
 * No filesystem calls, page scanning or runtime rebinding. */
int pn_cx_bind_named_disk(uint8_t* pages, uint32_t bytes, const struct pn_cx_binding* layout,
                          const uint8_t selected[32], const char* launcher, const char* name);
#endif
