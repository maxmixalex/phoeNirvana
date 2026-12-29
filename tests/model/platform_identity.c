#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "pn_platform_identity.h"
static unsigned char a[4096], b[4096];
static void word(unsigned at, unsigned v) {
    for (unsigned i = 0; i < 4; i++)
        a[at + i] = (unsigned char)(v >> (8 * i));
}
static void fixture(unsigned product) {
    memset(a, 0, sizeof a);
    word(0, 0x796eb03c);
    word(0x818, 0x4c9e5f91);
    word(0x804, product);
    word(0x81c, 5);
    word(0x830, 0x20000);
    word(0x834, 0x2c0000);
    word(0x82c, 0x320000);
    word(0x838, 0x400000);
    word(0x840, product == 0x11 ? 0xfe018011 : 0xfc018012);
    word(0x824, 320 | (240u << 16));
    word(0x828, 16 | (1u << 16));
    memcpy(b, a, sizeof a);
}
static int capture(struct pn_platform_identity* p, unsigned asic, unsigned signature) {
    return pn_platform_identity_capture(p, a, b, asic, signature, 0x01234567, 0x89abcdef);
}
static void refused(struct pn_platform_identity* p, unsigned asic, unsigned signature) {
    memset(p, 0xa5, sizeof *p);
    assert(!capture(p, asic, signature));
    struct pn_platform_identity zero = {0};
    assert(!memcmp(p, &zero, sizeof zero));
}
int main(void) {
    struct pn_platform_identity p, cm;
    unsigned cases = 0;
    /* Both physical families and the historical Firebird ID. */
    assert(pn_nand_matches_layout(0xeca10015u, 0));
    assert(!pn_nand_matches_layout(0x98a18015u, 0));
    assert(pn_nand_matches_layout(0xeca10015u, 1));
    assert(pn_nand_matches_layout(0xeca10115u, 1));
    assert(pn_nand_matches_layout(0x98a18015u, 1));
    assert(pn_nand_matches_layout(0xc8a18015u, 1));
    assert(pn_nand_matches_layout(0xc8a10015u, 1));
    assert(!pn_nand_matches_layout(0xc8a18015u, 0));
    assert(!pn_nand_matches_layout(0xc8a18415u, 1)); /* MLC */
    assert(!pn_nand_matches_layout(0xc8a18011u, 1)); /* smaller spare */
    assert(!pn_nand_matches_layout(0xc8a18025u, 1)); /* larger erase block */
    assert(!pn_nand_matches_layout(0xc8f18015u, 1)); /* different device */
    assert(!pn_nand_matches_layout(0x98a18415u, 1)); /* MLC */
    assert(!pn_nand_matches_layout(0x98aa8015u, 1)); /* 256 MiB */
    assert(!pn_nand_matches_layout(0x98a18025u, 1)); /* 256 KiB block */
    assert(!pn_nand_matches_layout(0x98a18016u, 1)); /* 4 KiB page */
    assert(!pn_nand_matches_layout(0x98a18011u, 1)); /* smaller spare */
    assert(!pn_nand_matches_layout(0x98a18055u, 1)); /* x16 */
    assert(!pn_nand_matches_layout(0xffa18015u, 1));
    assert(!pn_nand_matches_layout(0xffffffffu, 1));
    assert(pn_board_matches_guest(PN_BOARD_CX, 0));
    assert(!pn_board_matches_guest(PN_BOARD_CX, 1));
    assert(pn_board_matches_guest(PN_BOARD_CM_CAS, 1));
    assert(!pn_board_matches_guest(PN_BOARD_CM_CAS, 0));
    assert(!pn_board_matches_guest(PN_BOARD_CM, 1));
    assert(pn_board_matches_guest(PN_BOARD_CX_CAS, 1));
    assert(!pn_board_matches_guest(0, 0));
    const unsigned products[] = {0x11, 0x10, 0x0f, 0x10, 0x0f};
    const unsigned signatures[] = {0x102dc6b0, 0x102f0a10, 0x102f11a0, 0x103b18e0, 0x103b1f80};
    for (unsigned i = 0; i < 5; i++) {
        fixture(products[i]);
        assert(capture(&p, 0x10000101, signatures[i]));
        assert(pn_platform_identity_valid(&p));
        assert(p.product == products[i] * 16);
        assert(p.raw_asic == 0x10000101 && p.original_OS_signature == signatures[i]);
        assert(p.ram_profile_bytes == (i ? 0x04000000 : 0x02000000));
        if (!i)
            cm = p;
        ++cases;
    }
    fixture(0x10);
    word(0x81c, 0x185);
    memcpy(b, a, sizeof a);
    assert(capture(&p, 0x10000101, 0x103b1860));
    assert(p.product == 0x100 && p.ram_profile_bytes == (64u << 20));
    assert(capture(&p, 0x101, 0x103b1860));
    refused(&p, 0x10000101, 0x103b1f80);
    word(0x81c, 0x85);
    memcpy(b, a, sizeof a);
    assert(capture(&p, 0x101, 0x103b1860));
    cases += 4;
    fixture(0x11);
    b[4095] = 1;
    refused(&p, 0x10000101, signatures[0]);
    ++cases;
    fixture(0x10);
    refused(&p, 0x10000101, signatures[0]);
    ++cases;
    fixture(0x11);
    word(0x840, 0xfc018012);
    memcpy(b, a, sizeof a);
    refused(&p, 0x10000101, signatures[0]);
    ++cases;
    fixture(0x11);
    refused(&p, 0x10000202, signatures[0]);
    ++cases;
    fixture(0x11);
    refused(&p, 0x10000101, 0);
    ++cases;
    fixture(0x11);
    word(0x82c, 0x330000);
    memcpy(b, a, sizeof a);
    refused(&p, 0x10000101, signatures[0]);
    ++cases;
    fixture(0x11);
    word(0x824, 240 | (320u << 16));
    memcpy(b, a, sizeof a);
    refused(&p, 0x10000101, signatures[0]);
    ++cases;
    fixture(0x11);
    assert(!pn_platform_identity_capture(&p, a, a, 0x10000101, signatures[0], 0, 0));
    ++cases;
    fixture(0x11);
    assert(!pn_platform_identity_capture((void*)a, a, b, 0x10000101, signatures[0], 0, 0));
    assert(!memcmp(a, b, sizeof a));
    ++cases;
    p = cm;
    p.commit = 0;
    assert(!pn_platform_identity_valid(&p));
    ++cases;
    p = cm;
    p.raw_asic ^= 1;
    assert(!pn_platform_identity_valid(&p));
    ++cases;
    p = cm;
    p.build_tag0 ^= 1;
    assert(!pn_platform_identity_valid(&p));
    ++cases;
    printf("{\"passed\":true,\"cases\":%u,\"cm_record_hex\":\"", cases);
    for (unsigned i = 0; i < sizeof cm; i++)
        printf("%02x", ((unsigned char*)&cm)[i]);
    printf("\"}\n");
    return 0;
}
