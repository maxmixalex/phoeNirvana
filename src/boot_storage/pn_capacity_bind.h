/* SPDX-License-Identifier: MIT */
#ifndef PHOE_CAPACITY_BIND_H
#define PHOE_CAPACITY_BIND_H
#include <stdint.h>
#if defined(PN_LAUNCH_BROWSER) && !defined(PN_LAUNCH_NEST)
#error "The bounded browser layout requires its matching Nest banks"
#endif
#define PNCB_MAGIC 0x31424350u
#define PNCB_VERSION 1u
#define PNCB_REGION_START 0x1538000u
#define PNCB_REGION_END 0x16fc000u
/* Exact resident data banks of the separately admitted CM Nest image.
 * These bounds never extend the three sector-word publication extents. */
#define PNCB_NEST_IMAGE_BYTES 0x170b000u
#define PNCB_BROWSER_IMAGE_BYTES 0x170f000u
#define PNCB_NEST_PRIMARY_START 0x1543000u
#define PNCB_NEST_PRIMARY_END 0x16c2000u
#define PNCB_NEST_TAIL_START 0x1706000u
#define PNCB_NEST_TAIL_END 0x170b000u
/* All offsets name data symbols in the already verified common runtime.
 * The resident identity becomes read-only when its private MMU is enabled.
 * No branch, firmware check, file, journal, or page table is changed here. */
struct pncb_layout {
    uint32_t magic, version, image_bytes;
    uint32_t sector_offsets[3]; /* logical disk, gateway, outer close */
    uint32_t resident_identity_offset;
    uint8_t template_identity[24]; /* UUID16, protocol32, sectors32 */
};
enum pncb_result { PNCB_OK=0, PNCB_ARGUMENT=-5910, PNCB_LAYOUT=-5911,
                   PNCB_IDENTITY=-5912, PNCB_TEMPLATE=-5913 };
/* identity32: UUID16,sectors32,file_bytes32,protocol32,reserved-zero32.
 * Called once, with IRQ/FIQ masked and MMU/DCache disabled, only after the
 * ordinary Launcher validated that exact file and the decoder verified the
 * complete paired compressed and decompressed image digests. Failure before
 * publication leaves every byte of image unchanged. No allocation or I/O. */
int pncb_apply(void *image,uint32_t image_bytes,const struct pncb_layout *,
               const uint8_t identity32[32]);
#endif
