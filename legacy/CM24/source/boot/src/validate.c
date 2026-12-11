/* SPDX-License-Identifier: MIT */
#include "pn_boot.h"

_Static_assert(sizeof(struct pn_header) == PN_HEADER_BYTES, "wire header size");
_Static_assert(sizeof(struct pn_handoff) == 36, "assembly descriptor size");

uint32_t pn_crc32(const void *data, uint32_t count) {
    static const uint32_t nibble[16] = {
        0x00000000u,0x1db71064u,0x3b6e20c8u,0x26d930acu,
        0x76dc4190u,0x6b6b51f4u,0x4db26158u,0x5005713cu,
        0xedb88320u,0xf00f9344u,0xd6d6a3e8u,0xcb61b38cu,
        0x9b64c2b0u,0x86d3d2d4u,0xa00ae278u,0xbdbdf21cu
    };
    const uint8_t *p = data;
    uint32_t crc = 0xffffffffu;
    while (count--) {
        crc ^= *p++;
        crc = (crc >> 4) ^ nibble[crc & 15u];
        crc = (crc >> 4) ^ nibble[crc & 15u];
    }
    return ~crc;
}

int pn_range(uint32_t start, uint32_t count, uint32_t base, uint32_t size) {
    return count && start >= base && count <= size && start - base <= size - count;
}

int pn_overlap(uint32_t a, uint32_t an, uint32_t b, uint32_t bn) {
    /* Callers validate that both end addresses fit in uint32_t. */
    return a < b + bn && b < a + an;
}

enum pn_result pn_check_header(const struct pn_header *h, uint32_t model,
                               uint32_t ram_bytes) {
    if (h->magic != PN_PACKAGE_MAGIC || h->header_bytes != PN_HEADER_BYTES ||
        h->flags || h->reserved || !h->model_mask || (h->model_mask & ~3u))
        return PN_BAD_HEADER;
    if (pn_crc32(h, 60) != h->header_crc32) return PN_BAD_HEADER_CRC;
    if (!(h->model_mask & model) || (model != PN_MODEL_CM && model != PN_MODEL_CX))
        return PN_BAD_MODEL;
    if (ram_bytes != (model == PN_MODEL_CM ? PN_CM_RAM_BYTES : PN_CX_RAM_BYTES) ||
        h->min_ram_bytes > ram_bytes || (h->load_address & 3u) ||
        !pn_range(h->load_address, h->payload_bytes, PN_RAM_BASE, ram_bytes))
        return PN_BAD_RANGE;
    if ((h->entry_address & 3u) || h->payload_bytes < 4 ||
        !pn_range(h->entry_address, 4, h->load_address, h->payload_bytes))
        return PN_BAD_ENTRY;
    if ((h->stack_address & 7u) || h->stack_address < PN_RAM_BASE + 4096u ||
        h->stack_address > PN_RAM_BASE + ram_bytes ||
        pn_overlap(h->stack_address - 4096u, 4096u, h->load_address, h->payload_bytes))
        return PN_BAD_STACK;
    return PN_OK;
}

enum pn_result pn_check_stage(const struct pn_header *h, uint32_t stage,
                              uint32_t stage_bytes, uint32_t ram_bytes) {
    if ((stage & 3u) || !pn_range(stage, stage_bytes, PN_RAM_BASE, ram_bytes))
        return PN_BAD_RANGE;
    if (pn_overlap(stage, stage_bytes, h->load_address, h->payload_bytes))
        return PN_STAGE_OVERLAP;
    return PN_OK;
}

enum pn_result pn_check_boot2_stage(const struct pn_header *h, uint32_t stage,
                                   uint32_t stage_bytes, uint32_t stack,
                                   uint32_t ram_bytes) {
    if ((stage & 3u) || !pn_range(h->load_address,h->payload_bytes,PN_RAM_BASE,0x01800000u))
        return PN_BAD_RANGE;
    /* On the verified CM/CX Boot2 handoff, SP is the existing SRAM alias
     * 1800fa58. A small reader may occupy only the explicitly reserved upper
     * 8-KiB window of the real 128-KiB SRAM. This does not enlarge SRAM or
     * accept arbitrary MMIO addresses as a staging area. */
    int stage_sram = pn_range(stage,stage_bytes,0xa401c000u,0x2000u) ||
                     pn_range(stage,stage_bytes,0x1801c000u,0x2000u);
    int stage_ram = stage >= 0x11800000u &&
                    pn_check_stage(h,stage,stage_bytes,ram_bytes) == PN_OK;
    if (!stage_sram && !stage_ram) return PN_BAD_RANGE;
    int stack_sram = pn_range(stack-4096u,4096u,0xa4000000u,0x1c000u) ||
                     pn_range(stack-4096u,4096u,0x18000000u,0x1c000u);
    int stack_ram = stack >= 0x11801000u && stack <= PN_RAM_BASE+ram_bytes;
    if (!stack_sram && !stack_ram) return PN_BAD_STACK;
    if (stage_ram && stack_ram && pn_overlap(stage,stage_bytes,stack-4096u,4096u))
        return PN_STAGE_OVERLAP;
    return PN_OK;
}
