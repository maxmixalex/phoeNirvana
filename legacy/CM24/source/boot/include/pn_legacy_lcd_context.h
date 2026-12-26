/* SPDX-License-Identifier: MIT
 * Private handoff record for the legacy landscape LCD backend.
 * Layout only: this header performs no MMIO and changes no existing ABI.
 */
#ifndef PN_LEGACY_LCD_CONTEXT_H
#define PN_LEGACY_LCD_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

#define PN_LCD_BOOT_MAGIC 0x444c4e50u /* bytes: P N L D */

/* Logical size remains 320 x 240. Some W panels run a 240-clock TFT
 * line even though TIM0.PPL retains the legacy 320-pixel setting. */
static inline uint32_t pn_lcd_stride(uint32_t t0, uint32_t t1, uint32_t t2) {
    uint32_t ppl = (((t0 >> 2) & 63u) + 1u) * 16u;
    uint32_t lines = (t1 & 1023u) + 1u;
    uint32_t clocks = ((t2 >> 16) & 1023u) + 1u;
    if (ppl == 320u && lines == 240u && clocks == 320u)
        return 320u;
    if ((ppl == 320u || ppl == 240u) && lines == 320u && clocks == 240u)
        return 240u;
    return 0;
}
#define PN_LCD_BOOT_VERSION 1u
#define PN_LCD_BOOT_BYTES 0x80u
#define PN_LCD_BOOT_OFFSET 0x420u
#define PN_LCD_BOOT_DRAM 0x11800520u
#define PN_LCD_BOOT_VALID_CLCD (1u << 0)
#define PN_LCD_BOOT_VALID_BRIGHTNESS (1u << 1)
#define PN_LCD_BOOT_VALID_MANUFACTURING (1u << 2)
#define PN_LCD_BOOT_VALID_ALL 7u
#define PN_LCD_BOOT_SPI_PAIRS 8u

struct pn_legacy_lcd_pair {
    uint32_t command;
    uint32_t value;
};

struct pn_legacy_lcd_boot {
    uint32_t magic;                  /* 00 */
    uint32_t version;                /* 04 */
    uint32_t bytes;                  /* 08 */
    uint32_t valid;                  /* 0c: only actual captured fields */
    uint32_t timing[4];              /* 10: original CLCD TIM0..3 */
    uint32_t control;                /* 20: before quiesce clears 0x801 */
    uint32_t brightness;             /* 24: original 900f0020 */
    uint16_t width, height, bpp, color; /* 28: exact MANUF824..82b */
    uint32_t spi_count;              /* 30: exact MANUF844 */
    struct pn_legacy_lcd_pair spi[PN_LCD_BOOT_SPI_PAIRS]; /* 34: MANUF848..887 */
    uint16_t brightness_min;         /* 74: MANUF888 */
    uint16_t brightness_max;         /* 76: MANUF88a */
    uint16_t brightness_default;     /* 78: MANUF88c */
    int16_t brightness_step;         /* 7a: MANUF88e, original signed step */
    uint32_t crc32;                  /* 7c: IEEE CRC32 of preceding 124 bytes */
};

_Static_assert(sizeof(struct pn_legacy_lcd_boot) == PN_LCD_BOOT_BYTES, "PNLD layout size");
_Static_assert(offsetof(struct pn_legacy_lcd_boot, timing) == 0x10, "PNLD timing offset");
_Static_assert(offsetof(struct pn_legacy_lcd_boot, width) == 0x28, "PNLD geometry offset");
_Static_assert(offsetof(struct pn_legacy_lcd_boot, spi_count) == 0x30, "PNLD manufacturing offset");
_Static_assert(offsetof(struct pn_legacy_lcd_boot, brightness_min) == 0x74, "PNLD brightness offset");
_Static_assert(offsetof(struct pn_legacy_lcd_boot, crc32) == 0x7c, "PNLD checksum offset");

/* A count of zero is the original firmware's empty initialization table.
 * Count > 8 must be rejected. For each active pair, both words must fit in
 * eight bits: the original transfer sends exactly (command << 8) | value.
 * Unused pair slots are preserved but are not interpreted as commands.
 * MANUF values are board configuration, not an inferred live clock value.
 */
#endif
