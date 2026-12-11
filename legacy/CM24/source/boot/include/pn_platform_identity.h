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
struct pn_platform_identity {
    uint32_t magic,format,model,manufacturing_product;
    uint32_t product,memory_config,ram_profile_bytes,raw_asic;
    uint32_t original_OS_signature,manufacturing_crc32,build_tag0,build_tag1;
    uint32_t equal_read_count,manufacturing_bytes,crc32,commit;
};
_Static_assert(sizeof(struct pn_platform_identity)==PN_PLATFORM_IDENTITY_BYTES,"PNPI record size");
_Static_assert(offsetof(struct pn_platform_identity,crc32)==56,"PNPI CRC offset");
/* The two independent buffers must be actual 4096-byte original-OS READ NAND
 * results. This revalidates the manufacturing/profile contract and rejects
 * overlapping input/output storage; no caller-supplied product/RAM constant
 * is used to construct identity. A disjoint refused record remains all zero;
 * an overlap is rejected before any write to avoid corrupting source data.
 * Build tags identify the producing Launcher build, not physical identity. */
int pn_platform_identity_capture(struct pn_platform_identity *,
    const uint8_t *,const uint8_t *,uint32_t raw_asic,uint32_t original_signature,
    uint32_t build_tag0,uint32_t build_tag1);
int pn_platform_identity_valid(const struct pn_platform_identity *);
/* Reflected CRC-32 shared with the power adapter; no record or range change. */
uint32_t pn_platform_identity_crc32(const void *,uint32_t);
#endif
