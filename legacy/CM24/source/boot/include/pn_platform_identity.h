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
static inline int pn_nand_matches_layout(uint32_t id, int cx_driver) {
    uint32_t maker = id >> 24;
    uint32_t device = (id >> 16) & 0xffu;
    uint32_t cell = (id >> 8) & 0xffu;
    uint32_t extended = id & 0xffu;
    /* The CX driver has matching A1 records for 98 and C8 with identical
     * geometry. The CM driver has neither. Pass the real READID unchanged. */
    return (maker == 0xec || (cx_driver && (maker == 0x98 || maker == 0xc8))) && device == 0xa1 &&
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
    X(0x1037d160, PN_BOARD_CX, 0x10084ce0, 0x110a5a08, 0x100cc79c, 4696, 0x6abc22e0, 0x10082b80,   \
      4084, 0x78b8b149)                                                                            \
    X(0x1037d6c0, PN_BOARD_CX_CAS, 0x10084780, 0x11105a08, 0x100cc590, 4696, 0x5461ce94,           \
      0x10082620, 4084, 0x8843bd38)                                                                \
    X(0x10386e70, PN_BOARD_CX, 0x100857e8, 0x110ba208, 0x100cdb28, 4696, 0xb57735c3, 0x10083688,   \
      4084, 0xf90e0704)                                                                            \
    X(0x103873b0, PN_BOARD_CX_CAS, 0x100852a4, 0x1111e208, 0x100cd940, 4696, 0xc7b0731d,           \
      0x10083144, 4084, 0xaddf6041)                                                                \
    X(0x103b2ef0, PN_BOARD_CX_CAS, 0x1008e300, 0x113d1a14, 0x100dcd00, 5572, 0xf9848dbf,           \
      0x1008c0a8, 4332, 0x18500fd4)                                                                \
    X(0x103b27d0, PN_BOARD_CX, 0x1008e844, 0x1136da14, 0x100dce30, 5572, 0x1bb7170f, 0x1008c5ec,   \
      4332, 0x9610b23b)                                                                            \
    X(0x103b3020, PN_BOARD_CX, 0x1008e844, 0x1136da14, 0x100dce38, 5572, 0x4febc053, 0x1008c5ec,   \
      4332, 0xa65aae2d)                                                                            \
    X(0x103b3740, PN_BOARD_CX_CAS, 0x1008e328, 0x113d1a14, 0x100dcd1c, 5572, 0x1c15bbaa,           \
      0x1008c0d0, 4332, 0xeaf33353)                                                                \
    X(0x103b3a10, PN_BOARD_CX, 0x1008ed0c, 0x1136da14, 0x100dd324, 5572, 0x129da44c, 0x1008cab4,   \
      4332, 0x1b37d737)                                                                            \
    X(0x103b4130, PN_BOARD_CX_CAS, 0x1008e80c, 0x113d5a14, 0x100dd240, 5572, 0x703eda15,           \
      0x1008c5b4, 4332, 0xedfb541b)                                                                \
    X(0x103b18e0, PN_BOARD_CX, 0x1008ece8, 0x1136da14, 0x100dd318, 5572, 0x91b2f184, 0x1008ca90,   \
      4332, 0xfd39f9e9)                                                                            \
    X(0x103b1f80, PN_BOARD_CX_CAS, 0x1008e7cc, 0x113d1a14, 0x100dd200, 5572, 0x39783c42,           \
      0x1008c574, 4332, 0x4952097f)                                                                \
    X(0x10376090, PN_BOARD_CX_CAS, 0x10084250, 0x1110c608, 0x100cce74, 4536, 0xb5d6d1f0,           \
      0x10081d84, 4476, 0xe6253343)                                                                \
    X(0x10375620, PN_BOARD_CX, 0x100842c4, 0x110a8608, 0x100ccb8c, 4536, 0x963e2d09, 0x10081df8,   \
      4476, 0xf4de0c)                                                                              \
    X(0x1038c290, PN_BOARD_CX, 0x10088f9c, 0x110bda40, 0x100d2160, 5192, 0x5652046, 0x10086d54,    \
      4316, 0x7e89443c)                                                                            \
    X(0x1038c7d0, PN_BOARD_CX_CAS, 0x10088a58, 0x11121a40, 0x100d1f78, 5192, 0x2e06f171,           \
      0x10086810, 4316, 0x50d0049a)                                                                \
    X(0x1039c7a0, PN_BOARD_CX, 0x1008ae98, 0x1110da10, 0x100d5e3c, 5132, 0x43139e6d, 0x10088c50,   \
      4316, 0x55ab9c7c)                                                                            \
    X(0x1039cd20, PN_BOARD_CX_CAS, 0x1008a954, 0x11171a10, 0x100d5c58, 5132, 0x29e19574,           \
      0x1008870c, 4316, 0xcdd716be)                                                                \
    X(0x103a3100, PN_BOARD_CX, 0x1008b4d8, 0x1111da4c, 0x100d93d4, 5132, 0xd4e791db, 0x10089280,   \
      4332, 0x2bf35ddb)                                                                            \
    X(0x103a3690, PN_BOARD_CX_CAS, 0x1008af90, 0x11181a4c, 0x100d91f0, 5132, 0x7934bd2b,           \
      0x10088d38, 4332, 0x509fa2e7)                                                                \
    X(0x1037ccc0, PN_BOARD_CX_CAS, 0x10084ad0, 0x11105a08, 0x100cc898, 4536, 0x135fffe1,           \
      0x10082604, 4476, 0xe85b74e5)                                                                \
    X(0x103aa4e0, PN_BOARD_CX_CAS, 0x1008d534, 0x113b9a14, 0x100dbb6c, 5572, 0xf2bd1bc8,           \
      0x1008b2dc, 4332, 0x16ad6ee7)                                                                \
    X(0x103a9f50, PN_BOARD_CX, 0x1008da6c, 0x11355a14, 0x100dbd48, 5572, 0xef98c389, 0x1008b814,   \
      4332, 0x531c2a3e)                                                                            \
    X(0x1037c760, PN_BOARD_CX, 0x10085030, 0x110a5a08, 0x100ccaa4, 4536, 0x1100134c, 0x10082b64,   \
      4476, 0x6043e679)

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
