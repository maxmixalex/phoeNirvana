/* SPDX-License-Identifier: MIT */
#ifndef PN_UNIFIED_H
#define PN_UNIFIED_H
#include "disk_setup.h"
enum { PN_BACK_TO_MENU = 1 };
int pn_cx_host(uint32_t);
int pn_cx_roots(const char*, char[128], struct pnnest_handoff*);
int pn_cx_launch(const char*, struct pn_disk_progress*, uint8_t*, struct pnnest_handoff*,
                 uint32_t*);
int pn_cx_status(int, uint32_t);
void pn_image_begin(struct pn_disk_progress*, uint8_t*, uint32_t);
void pn_image_progress(struct pn_disk_progress*, unsigned, unsigned);
#endif
