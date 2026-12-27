/* SPDX-License-Identifier: MIT
 * Both CM 3.1 releases use the same battery, event and timer layouts.
 * Binding the verified service spans here keeps the live OS addresses
 * separate from the data copied into the common guest handoff.
 */
#ifndef PN_CM31_STOCK_H
#define PN_CM31_STOCK_H
#include "cm31_service_handoff.h"

struct pncm31_stock {
    uint32_t signature, product, base, table;
    struct {
        uint32_t entry, bytes, crc;
    } service[8];
};
static inline const struct pncm31_stock* pncm31_stock(void) {
    static const struct pncm31_stock profiles[] = {{0x102dc6b0,
                                                    0x11,
                                                    0x10b00000,
                                                    0x10a97754,
                                                    {{0x100a58cc, 0xd8, 0x12f5e0af},
                                                     {0x100a59e4, 0x2c, 0xc1be0f3c},
                                                     {0x100a5a5c, 0x2c, 0x77b41a14},
                                                     {0x100b3d78, 0x174, 0xf584bfb5},
                                                     {0x100b31b0, 0x958, 0x942e073d},
                                                     {0x100b3b08, 0x270, 0x9c4265b4},
                                                     {0x1026e9fc, 0x150, 0x3a1c14b0},
                                                     {0x102dbb34, 0xf0, 0xc20dfb4e}}},
                                                   {0x102dbf20,
                                                    0x12,
                                                    0x10aa4000,
                                                    0x10a3b034,
                                                    {{0x100a55e4, 0xd8, 0x152d5697},
                                                     {0x100a56fc, 0x2c, 0xafeeb14a},
                                                     {0x100a5774, 0x2c, 0x19e4a462},
                                                     {0x100b3a90, 0x174, 0x97652b24},
                                                     {0x100b2ec8, 0x958, 0x8c19ea0d},
                                                     {0x100b3820, 0x270, 0x8419ba8c},
                                                     {0x1026e26c, 0x150, 0x953f46b0},
                                                     {0x102db3a4, 0xf0, 0xc20dfb4e}}}};
    uint32_t sig = *(const volatile uint32_t*)0x10000020u;
    for (unsigned i = 0; i < sizeof profiles / sizeof profiles[0]; i++)
        if (profiles[i].signature == sig)
            return &profiles[i];
    return 0;
}
static inline int pncm31_services(const struct pncm31_stock* p, unsigned start, unsigned end) {
    for (unsigned i = start; i < end; i++)
        if (pncm31_service_crc((const void*)(uintptr_t)p->service[i].entry, p->service[i].bytes) !=
            p->service[i].crc)
            return 0;
    return 1;
}
#endif
