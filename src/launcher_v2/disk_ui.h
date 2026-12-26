/* SPDX-License-Identifier: MIT */
#ifndef PN_DISK_UI_H
#define PN_DISK_UI_H
#include <stdint.h>
struct pnla_state;
struct pn_disk_progress;
void pn_boot_hint(struct pnla_state*, int);
void pn_disk_bar(struct pnla_state*, unsigned, unsigned, unsigned, int);
int pn_disk_menu(struct pnla_state*, const volatile uint16_t*, const char*, const char*,
                 const char* const*, unsigned, struct pn_disk_progress*);
#endif
