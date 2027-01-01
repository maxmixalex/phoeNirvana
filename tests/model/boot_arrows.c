/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include <stdint.h>

enum { ACCEPT = 20, NEXT = 23, PREV, LEFT = 29, RIGHT };
#include "boot_arrows.h"

static unsigned x = 1164, y = 850, pressed, failed, reads;
int pn_touchpad_read(unsigned first, unsigned last, void* report) {
    uint8_t* packet = report;
    assert(!first && last == 10);
    reads++;
    if (failed)
        return 0;
    packet[0] = 1;
    packet[2] = (uint8_t)(x >> 8);
    packet[3] = (uint8_t)x;
    packet[4] = (uint8_t)(y >> 8);
    packet[5] = (uint8_t)y;
    packet[10] = (uint8_t)pressed;
    return 1;
}

int main(void) {
    struct pn_arrows pad;
    uint16_t tick = 100;
    pn_arrows_init(&pad, tick);
    assert(!pn_arrows_poll(&pad, tick));
    pressed = 1;
    y = 1650;
    assert(!pn_arrows_poll(&pad, tick - 25u));
    assert(reads == 1);
    tick -= PN_PAD_INTERVAL;
    assert(pn_arrows_poll(&pad, tick) == PREV);
    y = 15;
    tick -= PN_PAD_INTERVAL;
    assert(pn_arrows_poll(&pad, tick) == PREV);
    failed = 1;
    tick -= PN_PAD_INTERVAL;
    assert(!pn_arrows_poll(&pad, tick));
    failed = 0;
    tick -= PN_PAD_INTERVAL;
    assert(!pn_arrows_poll(&pad, tick));

    static const struct {
        unsigned xpos, ypos, direction;
    } samples[] = {
        {1164, 50, NEXT},   {1150, 1620, PREV},  {10, 790, LEFT},
        {2190, 790, RIGHT}, {1150, 790, ACCEPT}, {65535, 65535, 0},
    };
    for (unsigned i = 0; i < sizeof(samples) / sizeof(*samples); ++i) {
        x = samples[i].xpos;
        y = samples[i].ypos;
        pressed = 0;
        tick -= PN_PAD_INTERVAL;
        assert(!pn_arrows_poll(&pad, tick));
        pressed = 1;
        tick -= PN_PAD_INTERVAL;
        assert(pn_arrows_poll(&pad, tick) == samples[i].direction);
    }
}
