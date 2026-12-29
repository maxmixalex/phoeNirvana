/* SPDX-License-Identifier: MIT */
#include "pn_platform_identity.h"
static uint32_t rd32(const uint8_t* p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint32_t rd16(const uint8_t* p) {
    return p[0] | (uint32_t)p[1] << 8;
}
uint32_t pn_platform_identity_crc32(const void* data, uint32_t n) {
    const uint8_t* p = data;
    uint32_t c = ~0u;
    while (n--) {
        c ^= *p++;
        for (unsigned i = 0; i < 8; i++)
            c = (c >> 1) ^ ((0u - (c & 1u)) & 0xedb88320u);
    }
    return ~c;
}
static int distinct(const void* a, uint32_t an, const void* b, uint32_t bn) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a && b && x <= UINTPTR_MAX - an && y <= UINTPTR_MAX - bn && (x + an <= y || y + bn <= x);
}
static uint32_t signature_product(uint32_t s) {
    /* The fixed CM power slot only runs after CM host selection. Do not
     * copy all CX versions into this small, address-stable service. */
#if defined(PN_CM31_SERVICE) || defined(PN_CM_ONLY)
#define PN_MATCH(board) (PN_BOARD_MODEL(board) == 2u ? (board) : 0)
#else
#define PN_MATCH(board) (board)
#endif
    switch (s) {
#define PN_PRODUCT(sig, board, ...)                                                                \
    case sig:                                                                                      \
        return PN_MATCH(board);
        PN_STOCK_PROFILES(PN_PRODUCT)
#undef PN_PRODUCT
#undef PN_MATCH
    default:
        return 0;
    }
}
int pn_platform_identity_valid(const struct pn_platform_identity* p) {
    if (!p || p->magic != PN_PLATFORM_IDENTITY_MAGIC || p->format != PN_PLATFORM_IDENTITY_FORMAT ||
        p->equal_read_count != 2 || p->manufacturing_bytes != 4096 ||
        (p->raw_asic & 0x00ffffffu) != 0x101u || !signature_product(p->original_OS_signature) ||
        p->manufacturing_product != signature_product(p->original_OS_signature) ||
        p->product != (p->manufacturing_product << 4) ||
        p->crc32 != pn_platform_identity_crc32(p, 56) || p->commit != ((~p->crc32) | 1u))
        return 0;
    if (PN_BOARD_MODEL(p->manufacturing_product) == 2u)
        return p->model == 2 && p->memory_config == 0xfe018011u &&
               p->ram_profile_bytes == 0x02000000u;
    return p->model == 1 && p->memory_config == 0xfc018012u && p->ram_profile_bytes == 0x04000000u;
}
int pn_platform_identity_capture(struct pn_platform_identity* out, const uint8_t* a,
                                 const uint8_t* b, uint32_t asic, uint32_t signature, uint32_t tag0,
                                 uint32_t tag1) {
    if (!out || !distinct(a, 4096, b, 4096) || !distinct(out, sizeof *out, a, 4096) ||
        !distinct(out, sizeof *out, b, 4096))
        return 0;
    uint8_t* z = (uint8_t*)out;
    for (unsigned i = 0; i < sizeof *out; i++)
        z[i] = 0;
    uint32_t product = signature_product(signature), difference = 0;
    for (unsigned i = 0; i < 4096; i++)
        difference |= a[i] ^ b[i];
    uint32_t flags = rd32(a + 0x81c);
    int color_panel =
        flags == 5u || (PN_BOARD_MODEL(product) == 1u && (flags == 0x85u || flags == 0x185u));
    if (difference || !product || (asic & 0x00ffffffu) != 0x101u || rd32(a) != 0x796eb03cu ||
        rd32(a + 0x818) != 0x4c9e5f91u || rd16(a + 0x804) != product || !color_panel ||
        rd32(a + 0x830) != 0x20000u || rd32(a + 0x834) != 0x2c0000u ||
        rd32(a + 0x82c) != 0x320000u || rd32(a + 0x838) != 0x400000u || rd16(a + 0x824) != 320 ||
        rd16(a + 0x826) != 240 || rd16(a + 0x828) != 16 || rd16(a + 0x82a) != 1 ||
        rd32(a + 0x840) != (PN_BOARD_MODEL(product) == 2u ? 0xfe018011u : 0xfc018012u))
        return 0;
    struct pn_platform_identity p = {0};
    p.magic = PN_PLATFORM_IDENTITY_MAGIC;
    p.format = PN_PLATFORM_IDENTITY_FORMAT;
    p.model = PN_BOARD_MODEL(product);
    p.manufacturing_product = rd16(a + 0x804);
    p.product = p.manufacturing_product << 4;
    p.memory_config = rd32(a + 0x840);
    /* The two SDRAM geometry fields give the row and column increments
     * over 4 MiB. The layout check above bounds their sum to 3 or 4. */
    unsigned geometry = (p.memory_config & 7u) + ((p.memory_config >> 3) & 7u);
    p.ram_profile_bytes = (4u << 20) << geometry;
    p.raw_asic = asic;
    p.original_OS_signature = signature;
    p.manufacturing_crc32 = pn_platform_identity_crc32(a, 4096);
    p.build_tag0 = tag0;
    p.build_tag1 = tag1;
    p.equal_read_count = 2;
    p.manufacturing_bytes = 4096;
    p.crc32 = pn_platform_identity_crc32(&p, 56);
    p.commit = (~p.crc32) | 1u;
    if (!pn_platform_identity_valid(&p))
        return 0;
    const uint8_t* s = (const uint8_t*)&p;
    for (unsigned i = 0; i < sizeof *out; i++)
        z[i] = s[i];
    return 1;
}
