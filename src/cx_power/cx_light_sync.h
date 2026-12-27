/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_LIGHT_SYNC_H
#define PN_CX_LIGHT_SYNC_H

#include <stdint.h>

/* The native resume broadcast may visit the lamp before its LCD.
 * One private callback slot next to cx_lights_out in the class-27 image.
 * Boot, standalone display tests and LCD-first broadcasts leave it empty. */
typedef int (*pn_cx_light_callback)(void);
#define PN_CX_LIGHT_CALLBACK (*(volatile pn_cx_light_callback*)(uintptr_t)0x116c1ff4u)
static inline void pn_cx_backlight_ready(void) {
    pn_cx_light_callback complete = PN_CX_LIGHT_CALLBACK;
    if (complete)
        complete();
}

#endif
