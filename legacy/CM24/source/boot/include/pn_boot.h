/* SPDX-License-Identifier: MIT */
#ifndef PN_BOOT_H
#define PN_BOOT_H
#include <stdint.h>
#include <stddef.h>

#define PN_RAM_BASE 0x10000000u
#define PN_CX_RAM_BYTES 0x04000000u
#define PN_CM_RAM_BYTES 0x02000000u
#define PN_MODEL_CX 1u
#define PN_MODEL_CM 2u
#define PN_PACKAGE_MAGIC 0x3142504eu /* NPB1, little endian */
#define PN_HEADER_BYTES 64u

/* Wire format: sixteen little-endian words, then an uncompressed ARM image. */
struct pn_header {
    uint32_t magic, header_bytes, payload_bytes, load_address;
    uint32_t entry_address, stack_address, model_mask, min_ram_bytes;
    uint32_t flags, r0, r1, r2;
    uint32_t r3, payload_crc32, reserved, header_crc32;
};

/* pn_handoff reads all nine words before changing CPU state. */
struct pn_handoff {
    uint32_t source, destination, size, entry, stack;
    uint32_t r0, r1, r2, r3;
};

enum pn_result {
    PN_OK = 0, PN_BAD_HEADER, PN_BAD_HEADER_CRC, PN_BAD_MODEL,
    PN_BAD_RANGE, PN_BAD_ENTRY, PN_BAD_STACK, PN_BAD_PAYLOAD_CRC,
    PN_STAGE_OVERLAP
};

uint32_t pn_crc32(const void *data, uint32_t count);
enum pn_result pn_check_header(const struct pn_header *h, uint32_t model,
                               uint32_t ram_bytes);
enum pn_result pn_check_stage(const struct pn_header *h, uint32_t stage,
                              uint32_t stage_bytes, uint32_t ram_bytes);
enum pn_result pn_check_boot2_stage(const struct pn_header *h, uint32_t stage,
                                   uint32_t stage_bytes, uint32_t stack,
                                   uint32_t ram_bytes);
int pn_range(uint32_t start, uint32_t count, uint32_t base, uint32_t size);
int pn_overlap(uint32_t a, uint32_t an, uint32_t b, uint32_t bn);

#endif
