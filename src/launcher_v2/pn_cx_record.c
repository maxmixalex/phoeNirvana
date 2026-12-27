/* SPDX-License-Identifier: MIT
 * Carry the original boot record to a first-generation CX guest. The stock
 * desktop reclaims the loader scratch area. Use its own retained copies, not
 * the obsolete pointers, and never serialize a desktop snapshot in a package.
 */
#include "pn_cx_record.h"
#include "pn_sram_layout.h"

#define WORD(a) (*(const volatile uint32_t*)(uintptr_t)(a))
#define OFFSET CX_RECORD_OFFSET
#define SLOT 0x110u
#define LENGTH 270u

struct profile {
    uint32_t os, length, getter[2];
};
static const struct profile profiles[] = {
    {0x103b1860u, 0x100002e4u, {0x100002f0u, 0x100002fcu}},
    {0x103b1e60u, 0x100002e4u, {0x100002f0u, 0x100002fcu}},
};

static uint32_t value(uint32_t entry) {
    if (WORD(entry) != 0xe59f0000u || WORD(entry + 4) != 0xe12fff1eu)
        return 0;
    return WORD(entry + 8);
}

int pn_cx_record_slots(uint8_t* context, uint8_t* payload) {
    if (!context || !payload || ((uintptr_t)context & 3u))
        return -1;
    const struct profile* p = 0;
    for (unsigned i = 0; i < sizeof profiles / sizeof profiles[0]; ++i)
        if (profiles[i].os == WORD(0x10000020u))
            p = profiles + i;
    if (!p || value(p->length) != LENGTH)
        return -1;
    const volatile uint8_t* original = (const volatile uint8_t*)PN_BOOT_RECORD;
    for (unsigned i = 0; i < PN_BOOT_CONTEXT_BYTES; ++i)
        context[i] = i < PN_BOOT_RECORD_BYTES ? original[i] : 0;
    for (unsigned index = 0; index < 2; ++index) {
        uint32_t offset = OFFSET + index * SLOT;
        uint32_t* reference = (uint32_t*)(void*)(context + (index ? 0x54u : 8u));
        for (unsigned i = 0; i < SLOT; ++i)
            payload[offset - OFFSET + i] = 0;
        if (!*reference)
            continue;
        uint32_t saved = value(p->getter[index]);
        if (saved < 0x10000000u || saved > 0x14000000u - LENGTH)
            return -1;
        const volatile uint8_t* data = (const volatile uint8_t*)(uintptr_t)saved;
        for (unsigned i = 0; i < LENGTH; ++i)
            payload[offset - OFFSET + i] = data[i];
        *reference = 0x10000000u + offset;
    }
    return 0;
}

int pn_cx_record(uint8_t* context, uint8_t* payload) {
    return payload ? pn_cx_record_slots(context, payload + CX_RECORD_OFFSET) : -1;
}
