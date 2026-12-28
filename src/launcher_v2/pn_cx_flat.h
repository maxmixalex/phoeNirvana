/* SPDX-License-Identifier: MIT */
#ifndef PN_CX_FLAT_H
#define PN_CX_FLAT_H
#include "../native_app/pn_ndless_resource.h"
#include "cx_guest_adc.h"
#include "cx_stage.h"
#include "pn_cx_record.h"
#include "pn_nest_retained.h"
#include "pn_platform_identity.h"
#include <stdint.h>
#define CX_RAM 0x10000000u
#define CX_TOP 0x14000000u
#define CX_LENGTH (23u << 20)
#define CX_MAX_LENGTH (24u << 20)
#define CX_ADC 0x0153ff00u
#define CX_RESIDENT 0x01540000u
#define CX_PANEL 0x016c2000u

/* Only the values that must be sampled with the original OS alive. The
 * decoder binds these after it has finished using the output as history. */
struct cx_bindings {
    uint8_t identity[24];
    uint8_t path[128];
    uint32_t sectors;
    struct pn_platform_identity platform;
    uint32_t board_revision;
    struct cx_adc_input adc;
    struct cx_panel panel;
    struct pnnest_retained nest;
    uint8_t authority[528];
    uint8_t records[CX_RECORD_BYTES];
};
/* A tiny descriptor replaces any dependence on the stock heap's layout.
 * The SRAM stage saves this before reusing any former stock memory. */
enum { CX_INPUT_LIMIT = 16u << 20, CX_BLOCK = 256u << 10, CX_PIXELS = 320u * 240u * 2u };
struct cx_transfer {
    struct cx_bindings bindings;
    unsigned count, trailing, resource, os_id;
    struct cx_stage part[CX_INPUT_LIMIT / CX_BLOCK];
};
_Static_assert(sizeof(struct cx_transfer) <= 4096, "transfer descriptor");
static inline int cx_input(uint32_t bytes) {
    return bytes >= 146 && bytes < CX_INPUT_LIMIT;
}
static inline int cx_intersects(uint32_t a, uint32_t n, uint32_t b, uint32_t m) {
    return a < b + m && b < a + n;
}
#endif
