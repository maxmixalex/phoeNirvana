/* SPDX-License-Identifier: MIT
 * Producer contract for identity captured by the ordinary original-OS loader.
 * This extends the private context after the complete original record and LCD
 * profile. It is not an SRAM-capacity probe or a physical power qualification.
 */
#ifndef PN_PLATFORM_IDENTITY_H
#define PN_PLATFORM_IDENTITY_H
#include <stddef.h>
#include <stdint.h>
#define PN_PLATFORM_IDENTITY_MAGIC 0x49504e50u /* PNPI */
#define PN_PLATFORM_IDENTITY_FORMAT 0x00400001u
#define PN_PLATFORM_IDENTITY_OFFSET 0x4a0u
#define PN_PLATFORM_IDENTITY_BYTES 0x40u
#define PN_PLATFORM_IDENTITY_DRAM 0x118005a0u
/* Manufacturing ID describes the board. An OS signature supplies the
 * entry points and immutable windows for exactly one board. A board ID
 * alone never admits a new OS or enables hardware support. */
enum pn_board {
    PN_BOARD_CX_CAS = 0x0f,
    PN_BOARD_CX = 0x10,
    PN_BOARD_CM_CAS = 0x11,
    PN_BOARD_CM = 0x12
};
#define PN_BOARD_MODEL(id)                                                                         \
    (((id) == PN_BOARD_CM_CAS || (id) == PN_BOARD_CM)   ? 2u                                       \
     : ((id) == PN_BOARD_CX || (id) == PN_BOARD_CX_CAS) ? 1u                                       \
                                                        : 0u)

/* The same memory model can host either product. Match the guest family
 * separately, before opening any payload or offering disk maintenance. */
static inline int pn_board_matches_guest(uint32_t product, uint32_t cas) {
    return (cas == 0 && (product == PN_BOARD_CX || product == PN_BOARD_CM)) ||
           (cas == 1 && (product == PN_BOARD_CX_CAS || product == PN_BOARD_CM_CAS));
}

/* First-generation parallel flash. READID is packed in bus order.
 * A1 denotes 128 MiB x8. Bits 3:2 in the cell byte select SLC, while
 * the other bits vary across chip revisions. Extended ID 15 matches
 * the stock 2 KiB + 64 transfer, 64 pages per erase block. The resident
 * driver must also have an entry for this manufacturer and device. */
static inline int pn_nand_matches_layout(uint32_t id, int has_toshiba_a1) {
    uint32_t maker = id >> 24;
    uint32_t device = (id >> 16) & 0xffu;
    uint32_t cell = (id >> 8) & 0xffu;
    uint32_t extended = id & 0xffu;
    return (maker == 0xec || (maker == 0x98 && has_toshiba_a1)) && device == 0xa1 &&
           !(cell & 0x0c) && extended == 0x15;
}

/* Signature, board, NAND read, ADC state, ADC and NAND (start, bytes, CRC).
 * Generate only the fields needed by each independently linked target. */
#define PN_STOCK_PROFILES(X)                                                                       \
    X(0x102dbf20, PN_BOARD_CM, 0x1006e0ac, 0x10aafde8, 0x100afad8, 4464, 0x4ebce9a2, 0x1006c040,   \
      4184, 0xbb55ada4)                                                                            \
    X(0x102dc6b0, PN_BOARD_CM_CAS, 0x1006e03c, 0x10b0bde8, 0x100afdc0, 4464, 0x4260a25f,           \
      0x1006bfd0, 4184, 0xd08b70ed)                                                                \
    X(0x102f0a10, PN_BOARD_CX, 0x10071658, 0x10ab85e8, 0x100b32b8, 4464, 0x6a8837f3, 0x1006f5ec,   \
      4184, 0xfeb2ed8a)                                                                            \
    X(0x102f11a0, PN_BOARD_CX_CAS, 0x100715e8, 0x10b145e8, 0x100b35a0, 4464, 0x6e31eaaa,           \
      0x1006f57c, 4184, 0xd5e5c746)                                                                \
    X(0x103b1860, PN_BOARD_CX, 0x1008e5f4, 0x11369a14, 0x100dc948, 5572, 0xb3dc52d5, 0x1008c39c,   \
      4332, 0x6f0ce04b)                                                                            \
    X(0x103b1e60, PN_BOARD_CX_CAS, 0x1008e0b0, 0x113d1a14, 0x100dc784, 5572, 0xe43a4055,           \
      0x1008be58, 4332, 0x64c311af)                                                                \
    X(0x103b18e0, PN_BOARD_CX, 0x1008ece8, 0x1136da14, 0x100dd318, 5572, 0x91b2f184, 0x1008ca90,   \
      4332, 0xfd39f9e9)                                                                            \
    X(0x103b1f80, PN_BOARD_CX_CAS, 0x1008e7cc, 0x113d1a14, 0x100dd200, 5572, 0x39783c42,           \
      0x1008c574, 4332, 0x4952097f)

struct pn_platform_identity {
    uint32_t magic, format, model, manufacturing_product;
    uint32_t product, memory_config, ram_profile_bytes, raw_asic;
    uint32_t original_OS_signature, manufacturing_crc32, build_tag0, build_tag1;
    uint32_t equal_read_count, manufacturing_bytes, crc32, commit;
};
_Static_assert(sizeof(struct pn_platform_identity) == PN_PLATFORM_IDENTITY_BYTES,
               "PNPI record size");
_Static_assert(offsetof(struct pn_platform_identity, crc32) == 56, "PNPI CRC offset");
/* The two independent buffers must be actual 4096-byte original-OS READ NAND
 * results. This revalidates the manufacturing/profile contract and rejects
 * overlapping input/output storage; no caller-supplied product/RAM constant
 * is used to construct identity. A disjoint refused record remains all zero;
 * an overlap is rejected before any write to avoid corrupting source data.
 * Build tags identify the producing Launcher build, not physical identity. */
int pn_platform_identity_capture(struct pn_platform_identity*, const uint8_t*, const uint8_t*,
                                 uint32_t raw_asic, uint32_t original_signature,
                                 uint32_t build_tag0, uint32_t build_tag1);
int pn_platform_identity_valid(const struct pn_platform_identity*);
/* Reflected CRC-32 shared with the power adapter; no record or range change. */
uint32_t pn_platform_identity_crc32(const void*, uint32_t);
#endif
