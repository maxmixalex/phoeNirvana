/* SPDX-License-Identifier: MIT */
#include "charge_events.h"

static uint32_t value(const uint8_t* b) {
    return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

int cx_charge_translate(uint32_t id, const void* payload, uint32_t bytes, uint32_t seconds,
                        int32_t aux6_mv, struct cx_charge_actions* out) {
    if (!out)
        return -1;
    const uint8_t* data = payload;
    struct cx_charge_actions a = {.source = CX_PRESERVE_SOURCE};
    switch (id) {
    case 0x00100001:
        if (aux6_mv < 0)
            return -1;
        a.prepare = aux6_mv > 3000;
        break;
    case 0x00100003:
        a.reinitialize = 1;
        break;
    case 0x00100005:
        if (!data || bytes < 4)
            return -1;
        switch (value(data)) {
        case 8:
            a.event = 1;
            break;
        case 0x80000008:
            a.event = 2;
            break;
        case 2:
            a.event = 3;
            a.set_stamp = 1;
            a.stamp = seconds;
            break;
        case 0x80000002:
            a.event = 4;
            a.set_stamp = 1;
            break;
        }
        break;
    case 0x0010000a:
        a.event = 12;
        break;
    case 0x00710009:
    case 0x0071000a:
    case 0x0071000b:
    case 0x0071000d:
        if (!data || bytes < 1)
            return -1;
        if (data[0])
            break;
        if (id == 0x0071000b) {
            a.source = 0;
            a.event = 5;
        } else if (id == 0x00710009) {
            if (bytes < 8)
                return -1;
            uint32_t kind = value(data + 4);
            int powered = kind == 1 || kind == 3;
            a.source = powered ? 2 : 4;
            a.event = powered ? 8 : 9;
        } else {
            a.source = 1;
            a.event = 10;
        }
        break;
    }
    *out = a;
    return 0;
}
