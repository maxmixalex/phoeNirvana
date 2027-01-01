/* SPDX-License-Identifier: MIT
 * First-generation Touchpad controllers expose a click plus absolute X/Y,
 * not the separate keypad rows of the Clickpad. Read the current page-4
 * report from the active OS. The launcher never changes the sensor page.
 */
#ifndef PN_BOOT_ARROWS_H
#define PN_BOOT_ARROWS_H
#include <stdint.h>

extern int pn_touchpad_read(unsigned, unsigned, void*);

struct pn_arrows {
    uint16_t tick;
    uint8_t held;
    uint8_t latched;
};
enum { PN_PAD_INTERVAL = 512 }; /* 64 Hz on the 32,768 Hz down counter. */

static void pn_arrows_init(struct pn_arrows* pad, uint32_t tick) {
    pad->tick = (uint16_t)(tick + PN_PAD_INTERVAL);
    pad->held = 0;
    pad->latched = 0;
}

static unsigned pn_arrows_poll(struct pn_arrows* pad, uint32_t tick) {
    if ((uint16_t)(pad->tick - tick) < PN_PAD_INTERVAL)
        return pad->held;
    pad->tick = (uint16_t)tick;
    uint8_t packet[12] = {0};
    if (!pn_touchpad_read(0, 10, packet)) {
        /* A failed read must neither strand the release loop nor rearm a
         * held direction. Wait for a real release before accepting it again. */
        pad->held = 0;
        return 0;
    }
    if (!packet[10]) {
        pad->held = 0;
        pad->latched = 0;
    } else if (!pad->latched) {
        /* Big-endian, positive Y points up. The shared first-generation
         * coordinate range is also used by the Firebird keypad model. */
        enum { WIDTH = 0x918, HEIGHT = 0x69b };
        unsigned x = packet[2] * 256u + packet[3];
        unsigned y = packet[4] * 256u + packet[5];
        if (x > WIDTH || y > HEIGHT)
            return 0;
        pad->latched = 1;
        if (y >= 2 * HEIGHT / 3)
            pad->held = PREV;
        else if (y <= HEIGHT / 3)
            pad->held = NEXT;
        else if (x <= WIDTH / 3)
            pad->held = LEFT;
        else if (x >= 2 * WIDTH / 3)
            pad->held = RIGHT;
        else
            pad->held = ACCEPT;
    }
    return pad->held;
}
#endif
