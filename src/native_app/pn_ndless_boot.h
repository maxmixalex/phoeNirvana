/* SPDX-License-Identifier: MIT */
#ifndef PHOE_NDLESS_BOOT_H
#define PHOE_NDLESS_BOOT_H
#include <stdint.h>
enum pnnd_boot_phase { PNND_UNCHECKED=0,PNND_DISABLED=1,PNND_READY=2,
                       PNND_STARTING=3,PNND_ACTIVE=4,PNND_FAILED=5,PNND_UNAVAILABLE=6 };
extern uint32_t pnnd_boot_phase;
/* Original first-UI services have returned and no namespace lease is held. */
int pnapp_cm24_boot_ready(void);
/* Replaces only the old lazy-entry branch; never performs initialization. */
int pnapp_cm24_ndless_enabled(void);
#endif
