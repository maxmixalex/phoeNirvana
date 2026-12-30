/* SPDX-License-Identifier: MIT
 * Normal Ndless application. All file access and manufacturing reads occur
 * through the original OS before a bounded, separately linked SRAM handoff.
 */
#include "pn_boot.h"
#include "pn_compressed.h"
#include "pn_compressed_launch.h"
#include "pn_stage_record.h"
#include "pn_stage_build.h"
#include "pn_legacy_lcd_context.h"
#include "pn_identity_read.h"
#include "pn_resource_prepare.h"
#include "vendor/7zip/Sha256.h"
#include "expected_image.h"
#ifdef PN_LAUNCH_NEST
#include "pn_nest_handoff.h"
#include "pn_nest_setup_capacity31.h"
#endif
#ifdef PN_LAUNCH_ANIMATION
#include "pn_launcher_animation.h"
#define ANIMATION(stage,done,total) pnla_progress(&animation.state,stage,done,total)
#else
#define ANIMATION(stage,done,total) ((void)0)
#endif
#ifndef PN_PREPARE_RESOURCES
#define PN_PREPARE_RESOURCES pn_prepare_direct_i_resources
#endif

#ifdef PN_LAUNCH_CM31_SERVICE
#include "cm31_service_handoff.h"
/* All manufacturing/resource validation is over before live-enter. Reuse the
 * low prefix until quiesce succeeds; successful entry then retires that prefix
 * as its stack and cannot return to inspect this diagnostic. The complete
 * 0x800-byte context still fits the existing 10 KiB allocation. */
#define PN_DIAGNOSTIC_OFFSET 0u
_Static_assert(8192u+PN_BOOT_CONTEXT_BYTES==10240u,"CM context scratch extent");
_Static_assert(sizeof(struct pn_quiesce_diagnostic)<=8192u,"diagnostic prefix extent");
_Static_assert(PN_BOOT_CONTEXT_BYTES==PNCM31_CONTEXT_BYTES&&
               PN_NEST_CONTEXT_OFFSET+PN_NEST_CONTEXT_BYTES==PNCM31_HANDOFF_OFFSET&&
               PNCM31_HANDOFF_OFFSET+PNCM31_HANDOFF_BYTES==PN_BOOT_CONTEXT_BYTES,
               "CM power handoff follows the unchanged Nest record");
#else
#define PN_DIAGNOSTIC_OFFSET (8192u + PN_BOOT_CONTEXT_BYTES)
#endif
_Static_assert(PN_DIAGNOSTIC_OFFSET + sizeof(struct pn_quiesce_diagnostic) <= 10240u,
               "diagnostic record exceeds the existing validation scratch");
_Static_assert(PN_DIAGNOSTIC_OFFSET % _Alignof(struct pn_quiesce_diagnostic) == 0,
               "diagnostic record must be naturally aligned");
_Static_assert(PN_LCD_BOOT_OFFSET + PN_LCD_BOOT_BYTES == PN_PLATFORM_IDENTITY_OFFSET,
               "platform identity must follow the complete private display record");
_Static_assert(PN_PLATFORM_IDENTITY_OFFSET + PN_PLATFORM_IDENTITY_BYTES == PN_NEST_CONTEXT_OFFSET,
               "platform identity must precede Nest without changing existing fields");
#if defined(PN_LAUNCH_NEST) && !defined(PN_LAUNCH_CM31_SERVICE)
_Static_assert(PN_NEST_CONTEXT_OFFSET + PN_NEST_CONTEXT_BYTES == PN_BOOT_CONTEXT_BYTES,
               "Nest context extent must exactly fit the combined handoff");
#elif !defined(PN_LAUNCH_NEST)
_Static_assert(PN_NEST_CONTEXT_OFFSET == PN_BOOT_CONTEXT_BYTES,
               "baseline context must retain its original extent");
#endif
_Static_assert(PN_BOOT_CONTEXT_DRAM + PN_PLATFORM_IDENTITY_OFFSET == PN_PLATFORM_IDENTITY_DRAM,
               "platform identity handoff address differs");
_Static_assert(PN_BOOT_CONTEXT_DRAM + PN_LCD_BOOT_OFFSET == PN_LCD_BOOT_DRAM,
               "host and legacy display backend must agree on the handoff address");
_Static_assert(PN_SRAM_STATIC_LIMIT <= PN_SRAM_STACK - PN_SRAM_STACK_BYTES &&
               PN_SRAM_STATUS + PN_SRAM_STATUS_BYTES <= PN_BOOT_CONTEXT_SRAM,
               "preserved boot context must not overlap SRAM code/BSS/stack/status");

typedef void PN_FILE;
extern PN_FILE *pn_fopen(const char *, const char *);
extern uint32_t pn_fread(void *, uint32_t, uint32_t, PN_FILE *);
extern int pn_fclose(PN_FILE *);
extern int pn_ferror(PN_FILE *);
extern void *pn_malloc(uint32_t);
#ifdef PN_WARM
#include "warm_seed.h"
#define PN_EXTRA_BYTES PW_BYTES
#define PN_EXTRA_CHOICES sizeof(struct pn_switch_choices)
#else
#define PN_EXTRA_BYTES 0
#define PN_EXTRA_CHOICES 0
#endif
extern void pn_free(void *);
extern int pn_control_irqs(int);
extern void pn_show_dialog(int, const void *, const void *, const char **);
extern const uint8_t pn_sram_blob[] __attribute__((visibility("hidden")));
extern const uint8_t pn_sram_blob_end[] __attribute__((visibility("hidden")));
#ifdef PN_OTHER_BASE
extern const uint8_t pn_other_blob[] __attribute__((visibility("hidden")));
extern const uint8_t pn_other_blob_end[] __attribute__((visibility("hidden")));
#endif
extern const uint8_t _start[] __attribute__((visibility("hidden")));
extern const uint8_t __image_end[] __attribute__((visibility("hidden")));

struct host { uint32_t signature, model, product, read_nand, adc_active; };
static const struct host hosts[] = {
#define PN_HOST(sig, board, read, adc, ...) {sig, PN_BOARD_MODEL(board), board, read, adc},
    PN_STOCK_PROFILES(PN_HOST)
#undef PN_HOST
};
static const struct host *host_profile(uint32_t signature) {
    for (unsigned n = 0; n < sizeof(hosts)/sizeof(hosts[0]); ++n)
        if (hosts[n].signature == signature) return hosts + n;
    return 0;
}
static uint32_t rd32(const void *v) {
    const uint8_t *p = v;
    return p[0] | (uint32_t)p[1]<<8 | (uint32_t)p[2]<<16 | (uint32_t)p[3]<<24;
}
#ifdef PN_LAUNCH_CM31_SERVICE
static uint32_t rd16(const void *v) {
    const uint8_t *p = v; return p[0] | (uint32_t)p[1]<<8;
}
#endif
static inline int same(const void *a, const void *b, uint32_t bytes) {
    const uint8_t *x = a, *y = b; uint32_t difference = 0;
    while (bytes--) difference |= *x++ ^ *y++;
    return difference == 0;
}
static void copy(void *a, const void *b, uint32_t bytes) {
    uint8_t *x = a; const uint8_t *y = b; while (bytes--) *x++ = *y++;
}
static void utf16(uint16_t *out, const char *s, unsigned capacity) {
    unsigned n = 0; while (s[n] && n + 1 < capacity) { out[n] = (uint8_t)s[n]; ++n; }
    out[n] = 0;
}
static void error_message(const char *s) {
    uint16_t title[24], body[160]; const char *dialog[] = {"DLG", 0};
    utf16(title, "phoeNirvana", 24); utf16(body, s, 160);
    int mask = pn_control_irqs(0);
    pn_show_dialog(0, title, body, dialog);
    pn_control_irqs(mask);
}
/* Only software observations saved during this attempt are reported here.
 * The caller's existing path buffer is no longer needed after a safe return. */
static void diagnostic_text(char *out, unsigned *used, unsigned capacity, const char *text) {
    while (*text && *used + 1 < capacity) out[(*used)++] = *text++;
    if (capacity) out[*used] = 0;
}
static void diagnostic_hex(char *out, unsigned *used, unsigned capacity, uint32_t value) {
    static const char digits[] = "0123456789ABCDEF";
    for (unsigned shift = 28;; shift -= 4) {
        if (*used + 1 < capacity) out[(*used)++] = digits[(value >> shift) & 15];
        if (!shift) break;
    }
    if (capacity) out[*used] = 0;
}
static void diagnostic_field(char *out, unsigned *used, unsigned capacity,
                             const char *label, uint32_t value, int valid) {
    diagnostic_text(out, used, capacity, label);
    if (valid) diagnostic_hex(out, used, capacity, value);
    else diagnostic_text(out, used, capacity, "--------");
}
static const char *diagnostic_reason(uint32_t reason) {
    switch (reason) {
    case PN_QREASON_ASIC_FAMILY: return "ASIC family";
    case PN_QREASON_NAND_INITIAL: return "NAND initial";
    case PN_QREASON_OS_PROFILE: return "OS profile";
    case PN_QREASON_ADC_ACTIVE: return "ADC active";
    case PN_QREASON_ADC_CRC: return "ADC code CRC";
    case PN_QREASON_ADC_GATES: return "ADC gate bits";
    case PN_QREASON_ADC_CHANNEL: return "ADC channel";
    case PN_QREASON_NAND_LOWPOWER: return "NAND low power";
    case PN_QREASON_NAND_STATUS_FAIL: return "NAND status fail";
    case PN_QREASON_NAND_STATUS_TIMEOUT: return "NAND status timeout";
    case PN_QREASON_NAND_CRC: return "NAND driver CRC";
    case PN_QREASON_NAND_ID: return "NAND identity";
    case PN_QREASON_READID_DELAY: return "READID timer";
    case PN_QREASON_USB_CLOCK: return "USB clock ready";
    case PN_QREASON_LCD_PREFLIGHT: return "LCD SPI preflight";
    case PN_QREASON_CM31_POWER_CAPTURE: return "Original power state";
    default: return "Unclassified check";
    }
}
static void __attribute__((noinline)) format_device_error(char *out, unsigned capacity, int result,
                                                         const struct pn_quiesce_diagnostic *d) {
    unsigned used = 0;
    diagnostic_field(out, &used, capacity, "R=", (uint32_t)result, 1);
    diagnostic_field(out, &used, capacity, " reason=", d->reason,
                     d->version == PN_QUIESCE_DIAG_VERSION);
    diagnostic_text(out, &used, capacity, "\n");
    if (d->version != PN_QUIESCE_DIAG_VERSION) {
        diagnostic_text(out, &used, capacity, "No captured device state.\nOriginal OS preserved.");
        return;
    }
    diagnostic_text(out, &used, capacity, diagnostic_reason(d->reason));
    diagnostic_text(out, &used, capacity, "\n");
    diagnostic_field(out, &used, capacity, "ASIC=", d->raw_asic, d->valid_mask & PN_QDIAG_ASIC);
    diagnostic_field(out, &used, capacity, " MEMC=", d->raw_memc_status, d->valid_mask & PN_QDIAG_MEMC);
    diagnostic_text(out, &used, capacity, "\n");
    if (d->reason == PN_QREASON_ADC_ACTIVE) {
        diagnostic_field(out, &used, capacity, "ACTIVE=", d->adc_active, d->valid_mask & PN_QDIAG_ADC_ACTIVE);
        diagnostic_text(out, &used, capacity, "\n");
    } else if (d->reason == PN_QREASON_ADC_CRC || d->reason == PN_QREASON_NAND_CRC) {
        int nand = d->reason == PN_QREASON_NAND_CRC;
        int valid = d->valid_mask & (nand ? PN_QDIAG_NAND_CRC : PN_QDIAG_ADC_CRC);
        diagnostic_field(out, &used, capacity, "CRC=", nand ? d->nand_crc_actual : d->adc_crc_actual, valid);
        diagnostic_field(out, &used, capacity, " EXPECT=", nand ? d->nand_crc_expected : d->adc_crc_expected, valid);
        diagnostic_text(out, &used, capacity, "\n");
    } else if (d->reason == PN_QREASON_ADC_CHANNEL) {
        int valid = d->valid_mask & PN_QDIAG_ADC_CHANNEL;
        diagnostic_field(out, &used, capacity, "CH=", d->channel, valid);
        diagnostic_field(out, &used, capacity, " CMD=", d->channel_command, valid);
        diagnostic_field(out, &used, capacity, " COUNT=", d->channel_count, valid);
        diagnostic_field(out, &used, capacity, " DEST=", d->channel_destination, valid);
        diagnostic_text(out, &used, capacity, "\n");
    } else if (d->reason == PN_QREASON_NAND_ID) {
        diagnostic_field(out, &used, capacity, "ID=", d->nand_id, d->valid_mask & PN_QDIAG_NAND_ID);
        diagnostic_text(out, &used, capacity, "\n");
    } else if (d->reason == PN_QREASON_READID_DELAY) {
        int valid = d->valid_mask & PN_QDIAG_READID_DELAY;
        diagnostic_field(out, &used, capacity, "START=", d->delay_start, valid);
        diagnostic_field(out, &used, capacity, " END=", d->delay_end, valid);
        diagnostic_text(out, &used, capacity, "\n");
    } else if (d->reason == PN_QREASON_USB_CLOCK) {
        int valid = d->valid_mask & PN_QDIAG_USB_CLOCK;
        diagnostic_field(out, &used, capacity, "PORT=", d->usb_port, valid);
        diagnostic_field(out, &used, capacity, " READY=", d->usb_ready, valid);
        diagnostic_text(out, &used, capacity, "\n");
    }
    if (d->reason == PN_QREASON_ADC_GATES || d->reason == PN_QREASON_NAND_LOWPOWER ||
            d->reason == PN_QREASON_USB_CLOCK) {
        diagnostic_field(out, &used, capacity, "G18=", d->gate18, d->valid_mask & PN_QDIAG_GATES);
        diagnostic_field(out, &used, capacity, " G20=", d->gate20, d->valid_mask & PN_QDIAG_GATES);
        diagnostic_text(out, &used, capacity, "\n");
    }
    if (d->reason == PN_QREASON_NAND_INITIAL || d->reason == PN_QREASON_NAND_LOWPOWER ||
            d->reason == PN_QREASON_NAND_STATUS_FAIL || d->reason == PN_QREASON_NAND_STATUS_TIMEOUT ||
            d->reason == PN_QREASON_NAND_ID || d->reason == PN_QREASON_READID_DELAY) {
        diagnostic_field(out, &used, capacity, "NAND=", d->nand_status, d->valid_mask & PN_QDIAG_NAND_STATUS);
        diagnostic_text(out, &used, capacity, "\n");
    }
    diagnostic_text(out, &used, capacity, "Original OS preserved.");
}

#ifndef PN_DISK_FAMILY
static int sibling(char *out, const char *program, const char *name) {
    uint32_t len = 0, slash = 0;
    while (program[len]) {
        if (len >= 220) return 0;
        out[len] = program[len]; if (program[len] == '/') slash = len + 1; ++len;
    }
    if (!slash) return 0;
    for (len = 0;; ++len) {
        if (slash + len >= 255) return 0;
        out[slash + len] = name[len]; if (!name[len]) return 1;
    }
}
#endif
static int table_memory(uint32_t address, uint32_t n, uint32_t ram) {
    return pn_range(address, n, PN_RAM_BASE, ram) ||
           pn_range(address, n, PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES);
}
static int identity_span(uint32_t address, uint32_t n, uint32_t ram) {
    uint32_t ctl, ttbr;
    if (!n || address > 0xffffffffu - (n - 1)) return 0;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(ctl));
    if (!(ctl & 1)) return 1;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(ttbr));
    ttbr &= 0xffffc000u;
    if (!table_memory(ttbr, 16384, ram)) return 0;
    const volatile uint32_t *l1 = (const volatile uint32_t *)ttbr;
    uint32_t own = l1[ttbr >> 20];
    if ((own & 3) != 2 || (own & 0xfff00000) != (ttbr & 0xfff00000)) return 0;
    uint32_t last = (address + n - 1) & ~4095u;
    for (uint32_t page = address & ~4095u;; page += 4096) {
        uint32_t d = l1[page >> 20], physical;
        if ((d & 3) == 2) physical = (d & 0xfff00000) | (page & 0xfffff);
        else if ((d & 3) == 1) {
            uint32_t l2 = d & 0xfffffc00;
            if (!table_memory(l2, 1024, ram)) return 0;
            own = l1[l2 >> 20];
            if ((own & 3) != 2 || (own & 0xfff00000) != (l2 & 0xfff00000)) return 0;
            uint32_t p = ((const volatile uint32_t *)l2)[(page >> 12) & 255];
            if ((p & 3) != 2) return 0;
            physical = p & ~4095u;
        } else return 0;
        if (physical != page) return 0;
        if (page == last) break;
    }
    return 1;
}
/* The v11 handoff copies SRAM while the original MMU is still active. None
 * of those stores may destroy its live translation tables. Ranges use a
 * subtraction comparison so an unrelated table at the address-space end
 * cannot make an overflowing end address appear safe. */
static int overlaps(uint32_t address, uint32_t bytes,
                    uint32_t other, uint32_t other_bytes) {
    return address < other ? other - address < bytes :
                             address - other < other_bytes;
}
static int transition_table_overlap(uint32_t address, uint32_t bytes,
                                    uint32_t scratch) {
    return overlaps(address, bytes, PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES) ||
           overlaps(address, bytes, scratch, PN_TRANSITION_STACK_BYTES);
}
static int transition_writable_span(uint32_t address, uint32_t bytes,
                                    uint32_t ram, uint32_t domains) {
    if (!identity_span(address, bytes, ram)) return 0;
    uint32_t ttbr;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(ttbr));
    const volatile uint32_t *l1 = (const volatile uint32_t *)(ttbr & 0xffffc000u);
    uint32_t last = (address + bytes - 1u) & ~1023u;
    for (uint32_t page = address & ~1023u;; page += 1024u) {
        uint32_t d = l1[page >> 20];
        uint32_t domain = (domains >> (2u * ((d >> 5) & 15u))) & 3u;
        if (domain != 1u && domain != 3u) return 0;
        if (domain == 1u) {
            uint32_t ap;
            if ((d & 3u) == 2u) ap = (d >> 10) & 3u;
            else {
                /* identity_span already bounded/validated this coarse table
                 * and required an identity small-page descriptor. ARM926
                 * small pages have four independent 1-KiB AP fields. */
                const volatile uint32_t *l2 = (const volatile uint32_t *)(d & 0xfffffc00u);
                uint32_t p = l2[(page >> 12) & 255u];
                ap = (p >> (4u + 2u * ((page >> 10) & 3u))) & 3u;
            }
            /* All nonzero AP encodings permit privileged writes. Reject
             * AP=0 conservatively instead of relying on c1 S/R behavior. */
            if (!ap) return 0;
        }
        if (page == last) break;
    }
    return 1;
}
__attribute__((visibility("hidden"), noinline))
uint32_t pn_transition_memory_reason(uint32_t image, uint32_t image_bytes,
                                     uint32_t scratch, uint32_t ram,
                                     uint32_t *observed) {
    /* The payload has already passed its own complete DRAM range check.
     * Requiring these other read sources in DRAM excludes every new SRAM
     * write, including context, text, BSS, stack and status. */
    *observed = image;
    if (!image_bytes || !pn_range(image, image_bytes, PN_RAM_BASE, ram))
        return PN_MEMORY_IMAGE_RANGE;
    *observed = scratch;
    /* Keep word-aligned context/source accesses. The transition rounds only
     * SP down to eight bytes; its full protected allocation remains intact. */
    if (scratch & 3u) return PN_MEMORY_SCRATCH_ALIGNMENT;
    if (!pn_range(scratch, 10240u, PN_RAM_BASE, ram)) return PN_MEMORY_SCRATCH_RANGE;
    if (overlaps(image, image_bytes, scratch, PN_TRANSITION_STACK_BYTES))
        return PN_MEMORY_IMAGE_STACK_OVERLAP;
    uint32_t ctl, ttbr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(ctl));
    if (!(ctl & 1u)) { *observed = 0; return 0; }
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(ttbr));
    ttbr &= 0xffffc000u;
    *observed = ttbr;
    if (!table_memory(ttbr, 16384u, ram)) return PN_MEMORY_L1_RANGE;
    if (transition_table_overlap(ttbr, 16384u, scratch))
        return PN_MEMORY_L1_WRITE_OVERLAP;
    const volatile uint32_t *l1 = (const volatile uint32_t *)ttbr;
    uint32_t own = l1[ttbr >> 20];
    if ((own & 3u) != 2u || (own & 0xfff00000u) != (ttbr & 0xfff00000u))
        return PN_MEMORY_L1_IDENTITY;
    for (unsigned n = 0; n != 4096; ++n) {
        uint32_t d = l1[n], kind = d & 3u;
        if (kind == 1u && transition_table_overlap(d & 0xfffffc00u, 1024u, scratch)) {
            *observed = d & 0xfffffc00u; return PN_MEMORY_COARSE_WRITE_OVERLAP;
        }
        if (kind == 3u && transition_table_overlap(d & 0xfffff000u, 4096u, scratch)) {
            *observed = d & 0xfffff000u; return PN_MEMORY_FINE_WRITE_OVERLAP;
        }
    }
    uint32_t domains;
    __asm__ volatile("mrc p15,0,%0,c3,c0,0" : "=r"(domains));
    *observed = scratch;
    if (!transition_writable_span(scratch, PN_TRANSITION_STACK_BYTES, ram, domains))
        return PN_MEMORY_STACK_WRITE_MAPPING;
    *observed = PN_BOOT_CONTEXT_SRAM;
    if (!transition_writable_span(PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES, ram, domains))
        return PN_MEMORY_CONTEXT_WRITE_MAPPING;
    *observed = PN_SRAM_STAGE;
    if (!transition_writable_span(PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES, ram, domains))
        return PN_MEMORY_SRAM_WRITE_MAPPING;
    *observed = 0;
    return 0;
}
__attribute__((visibility("hidden"), noinline))
int pn_transition_memory_safe(uint32_t image, uint32_t image_bytes,
                              uint32_t scratch, uint32_t ram) {
    uint32_t observed;
    return pn_transition_memory_reason(image, image_bytes, scratch, ram, &observed) == 0;
}
/* The retained slot must be the same uncached MMIO page before and after
 * MMU disable. No journal access occurs until these mappings are verified. */
static int journal_mmio_mapping(uint32_t address, uint32_t ram) {
    if (!identity_span(address, 64, ram)) return 0;
    uint32_t ctl, ttbr;
    __asm__ volatile("mrc p15,0,%0,c1,c0,0" : "=r"(ctl));
    if (!(ctl & 1u)) return 1;
    __asm__ volatile("mrc p15,0,%0,c2,c0,0" : "=r"(ttbr));
    const volatile uint32_t *l1 = (const volatile uint32_t *)(ttbr & 0xffffc000u);
    uint32_t d = l1[address >> 20];
    if ((d & 3u) == 2u) return !(d & 8u);
    const volatile uint32_t *l2 = (const volatile uint32_t *)(d & 0xfffffc00u);
    return !(l2[(address >> 12) & 255u] & 8u);
}
#ifdef PN_UNIFIED
int pn_last_boot_words(unsigned int words[14]) {
    struct pn_stage_record record;
    if (!journal_mmio_mapping(PN_STAGE_RECORD_ADDRESS, PN_CX_RAM_BYTES)) return -1;
    pn_stage_read(&record);
    if (!pn_stage_record_valid(&record)) return record.word[0] == PN_STAGE_MAGIC ? -2 : 0;
    for (unsigned i = 0; i < 14; ++i) words[i] = record.word[i];
    return 1;
}
#endif
/* Snapshot the original firmware handoff before the first allocation can reuse
 * its DRAM records. ROM entry values are checked after switching to physical
 * addressing; old OS virtual address zero can refer to SRAM instead of ROM. */
static int capture_boot_context(uint8_t *out, uint32_t ram) {
    if (!identity_span(PN_BOOT_RECORD, PN_BOOT_RECORD_BYTES, ram)) return 0;
    for (uint32_t n = 0; n < PN_BOOT_CONTEXT_BYTES; ++n) out[n] = 0;
    copy(out, (const void *)PN_BOOT_RECORD, PN_BOOT_RECORD_BYTES);
    uint32_t api = rd32(out + 0x38);
    if ((api & 3) || !api || !pn_range(api, 32, 0, 0x80000u)) return 0;
    uint32_t record = rd32(out + 8);
    if (record) {
        if (!pn_range(record, PN_BOOT_IDENTITY_BYTES, PN_RAM_BASE, ram) ||
            !identity_span(record, PN_BOOT_IDENTITY_BYTES, ram)) return 0;
        copy(out + 0x200, (const void *)record, PN_BOOT_IDENTITY_BYTES);
        *(uint32_t *)(out + 8) = PN_BOOT_CONTEXT_DRAM + 0x200;
    }
    record = rd32(out + 0x54);
    if (record) {
        if (!pn_range(record, PN_BOOT_IDENTITY_BYTES, PN_RAM_BASE, ram) ||
            !identity_span(record, PN_BOOT_IDENTITY_BYTES, ram)) return 0;
        copy(out + 0x310, (const void *)record, PN_BOOT_IDENTITY_BYTES);
        *(uint32_t *)(out + 0x54) = PN_BOOT_CONTEXT_DRAM + 0x310;
    }
    return 1;
}
#ifndef PN_PAIRED_DECODE
static uint32_t digest(const void *data, uint32_t bytes, uint8_t out[32]
#ifdef PN_LAUNCH_ANIMATION
                   ,struct pnla_state *animation
#endif
                   ) {
    CSha256 state; Sha256_Init(&state);
    uint32_t crc=0;
#ifdef PN_LAUNCH_ANIMATION
    for (uint32_t done=0;done<bytes;) {
        uint32_t n=bytes-done;if(n>65536u)n=65536u;
        /* Advance both digests for this exact span before drawing. A
         * second full CRC pass used to freeze the last validation frame. */
        const uint8_t *block=(const uint8_t *)data+done;
        Sha256_Update(&state,block,n);
        crc=pncp_crc32_extend(crc,block,n);done+=n;
        pnla_progress(animation,PNLA_PAYLOAD_HASH,done,bytes);
    }
#else
    Sha256_Update(&state,data,bytes);
    crc=pncp_crc32(data,bytes);
#endif
    Sha256_Final(&state, out);
    return crc;
}
#endif
static int manufacturing(const struct host *h, uint8_t *scratch,
                         struct pn_legacy_lcd_boot *display,
                         struct pn_platform_identity *identity) {
    if (!pn_identity_read(identity,scratch,h->signature,h->read_nand,
                          PN_STAGE_BUILD_TAG0,PN_STAGE_BUILD_TAG1)) return 0;
    /* These fields are taken from the same two matching manufacturer reads.
     * Resource preparation later reuses only the first 4096 scratch bytes. */
    copy(&display->width, scratch + 0x824, 8);
    copy(&display->spi_count, scratch + 0x844, 76);
    uint32_t low = display->brightness_min, high = display->brightness_max;
    if (low > high) { uint32_t swap = low; low = high; high = swap; }
    if (display->spi_count > PN_LCD_BOOT_SPI_PAIRS ||
        display->brightness_default < low || display->brightness_default > high) return 0;
    for (uint32_t i = 0; i < display->spi_count; ++i)
        if (display->spi[i].command > 0xff || display->spi[i].value > 0xff) return 0;
    display->valid = PN_LCD_BOOT_VALID_MANUFACTURING;
#ifdef PN_LAUNCH_CM31_SERVICE
    {
        struct pncm31_identity_seed *seed=(void *)((uint8_t *)identity+
            PNCM31_HANDOFF_OFFSET-PN_PLATFORM_IDENTITY_OFFSET);
        seed->magic=PNCM31_IDENTITY_SEED_MAGIC;
        seed->hardware_revision=rd16(scratch+0x806);
        seed->manufacturing_crc=identity->manufacturing_crc32;
        seed->crc=pncm31_service_crc(seed,12);
    }
#endif
    return 1;
}

/* Capture the running original driver's panel configuration only after all
 * file I/O has completed. Mask interrupts just for the six register reads so
 * the original OS cannot change its display or backlight halfway through.
 * This is a read-only observation; quiesce owns the later power transition. */
static int capture_display(struct pn_legacy_lcd_boot *display, uint32_t ram) {
    if (display->valid != PN_LCD_BOOT_VALID_MANUFACTURING ||
        !identity_span(0xc0000000u, 0x1cu, ram) ||
        !identity_span(0x900f0020u, 4, ram)) return 0;
    uint32_t previous;
    __asm__ volatile("mrs %0,cpsr" : "=r"(previous) : : "memory");
    uint32_t masked = previous | 0xc0u;
    __asm__ volatile("msr cpsr_c,%0" : : "r"(masked) : "memory");
    for (uint32_t i = 0; i != 4; ++i)
        display->timing[i] = ((const volatile uint32_t *)0xc0000000u)[i];
    display->control = *(const volatile uint32_t *)0xc0000018u;
    display->brightness = *(const volatile uint32_t *)0x900f0020u;
    __asm__ volatile("msr cpsr_c,%0" : : "r"(previous) : "memory");
    /* PL110 pixels-per-line, lines-per-panel and TFT clocks-per-line must
     * describe the manufacturer geometry. The active original display must
     * be single-panel color TFT RGB565, enabled and powered. Other proven
     * original timing/polarity/control bits are preserved without invention. */
    if (display->width != 320u || display->height != 240u ||
        !pn_lcd_stride(display->timing[0], display->timing[1], display->timing[2]) ||
        (display->control & 0x8bfu) != 0x82du) return 0;
    display->magic = PN_LCD_BOOT_MAGIC;
    display->version = PN_LCD_BOOT_VERSION;
    display->bytes = PN_LCD_BOOT_BYTES;
    display->valid = PN_LCD_BOOT_VALID_ALL;
    display->crc32 = pncp_crc32(display, offsetof(struct pn_legacy_lcd_boot, crc32));
    return 1;
}

#ifdef PN_LAUNCH_ANIMATION
#include "boot_animation.inc"
static void setup_animation(struct pnla_host *animation,struct pnla_ops *ops,uint32_t ram,uint32_t stack_top){
    /* Individual PIC function references: a constant pointer-table initializer
     * would create absolute .data relocations in this nonrelocating PRG. */
    ops->lock=animation_lock;ops->unlock=animation_unlock;
    ops->ticks=animation_ticks;ops->capture=animation_capture;
    ops->prepare=animation_prepare;ops->publish=animation_publish;
    animation->ram=ram;
    animation->stack_top=stack_top;
}
#ifdef PN_DISK_FAMILY
#include "disk_ui.h"
#ifdef PN_UNIFIED
#include "boot_identity.h"
/* CX normally reads identity only at handoff. Borrow the two input pages
 * below the retained context, and cache only the labels for this menu. */
static void describe_on_demand(struct pn_disk_progress *ui){
    struct pnla_host *a=ui->owner;
    struct pn_platform_identity id;
    uint32_t sig=*(const volatile uint32_t *)0x10000020u;
    const struct host *h=host_profile(sig);
    if(h && pn_identity_read(&id,(uint8_t *)a->scratch,sig,h->read_nand,
                             PN_STAGE_BUILD_TAG0,PN_STAGE_BUILD_TAG1)){
        pn_describe_host(ui,sig,&id);
        ui->describe=0;
    }
}
#endif
static void setup_close(struct pnla_host *a){
    pnla_restore(&a->state);
    if(a->backup)pn_free(a->backup);
    a->backup=0;a->payload=0;a->payload_bytes=0;
}
static int setup_menu(struct pn_disk_progress *ui,const char *title,const char *detail,
                      const char *const *items,unsigned count){
    struct pnla_host *a=ui->owner;
    if(!journal_mmio_mapping(0x900e0000u,a->ram)||!journal_mmio_mapping(0x900b0000u,a->ram))return -1;
    if(!a->backup){
        a->backup=pn_malloc(PNBA_WIDTH*PNBA_HEIGHT*2u);
        if(!a->backup||!pnla_begin(&a->state,ui->ops,a,a->backup,PNBA_WIDTH*PNBA_HEIGHT)){
            setup_close(a);
            error_message("Close open documents and try again.");
            return -1;
        }
    }
    return pn_disk_menu(&a->state,(const volatile uint16_t *)0x900e0010u,title,detail,items,count,ui);
}
/* Touchpad matrix row 2, column 8 (EE). Poll only while the host owns input. */
static int boot_key(const volatile uint16_t *row){
    return row && (*row & (1u<<8));
}
/* Hand the borrowed display directly back to the loading animation.
 * The single stock backup is retained until an actual exit. */
static void setup_resume(struct pnla_host *a){
    struct pnla_state *s=&a->state;
    if(!s->render.active)return;
    const struct pnla_ops *ops=s->ops;
    uint32_t mask=ops->lock(a);
    ops->prepare(a);
    pnba_release(&s->render,PNBA_OWNER_LAUNCHER);
    if(pnba_begin(&s->render,s->frame.pixels,s->frame.count,s->frame.stride,
                  s->frame.format,PNBA_OWNER_LAUNCHER,ops->ticks(a)))
        ops->publish(a,s->frame.pixels,s->frame.stride,0,PNBA_HEIGHT);
    ops->unlock(a,mask);
}
/* One display owner for all setup pages, including disk I/O. */
static void setup_frame(struct pn_disk_progress *ui,unsigned phase,unsigned done) {
    struct pnla_host *a=ui->owner;
    if(!phase){
        a->payload=(uint32_t)ui->buffer;a->payload_bytes=ui->size;
        phase=1;
    } else if(phase==3){
        /* Keep the frame until the file is published or an error is shown. */
        a->payload=0;a->payload_bytes=0;
        return;
    }
    pn_disk_bar(&a->state,phase,done,ui->total_bytes,ui->operation);
}
#endif
static void start_image(struct pnla_host *a,const struct pnla_ops *ops,uint8_t *payload,uint32_t bytes){
    a->payload=(uint32_t)payload;a->payload_bytes=bytes;
    /* Optional screen rollback memory is requested only after the large
     * compressed allocation succeeded. Failure never rejects the boot. */
#ifdef PN_DISK_FAMILY
    if(a->backup) setup_resume(a);
    else
#endif
    {
    a->backup=pn_malloc(PNBA_WIDTH*PNBA_HEIGHT*2u);
    if (a->backup && !pnla_begin(&a->state,ops,a,
                                      a->backup,PNBA_WIDTH*PNBA_HEIGHT)) {
        pn_free(a->backup);a->backup=0;
    }
    }
    pnla_progress(&a->state,PNLA_PREPARE,1,1);
}
#ifdef PN_UNIFIED
#include "pn_unified.h"
#include "boot_package.h"
void pn_image_begin(struct pn_disk_progress *ui,uint8_t *payload,uint32_t bytes){
    struct pnla_host *a=ui->owner;
    start_image(a,ui->ops,payload,bytes);
}
void pn_image_progress(struct pn_disk_progress *ui,unsigned done,unsigned total){
    struct pnla_host *a=ui->owner;
    pnla_progress(&a->state,PNLA_PAYLOAD_READ,done,total);
}
#endif
#endif

int pn_main(int argc, char **argv) {
    const char *error = "Cannot open payload.pncz.tns beside the launcher.";
    uint32_t cpsr; __asm__ volatile("mrs %0,cpsr" : "=r"(cpsr));
    /* Ndless 3.1's syscall dispatcher requires the caller's SVC stack. */
    if ((cpsr & 31) != 0x13 || argc != 1 || !argv || !argv[0]) return 1;
    uint32_t signature = *(const volatile uint32_t *)0x10000020u;
    int cx=0;
#ifdef PN_UNIFIED
    cx=pn_cx_host(signature);
    if(cx<0)return 1;
#endif
    const struct host *host = host_profile(signature);
    if (!cx && (!host || host->model != PN_EXPECTED_MODEL ||
        (*(volatile uint32_t *)0x900a0000u & 0x00ffffffu) != 0x101)) {
        error_message("This launcher does not match the original OS or hardware model."); return 1;
    }
    if (!cx && !host->adc_active) {
        error_message("This original OS does not yet have a verified peripheral shutdown profile."); return 1;
    }
    uint32_t ram = !cx && host->model == 2 ? PN_CM_RAM_BYTES : PN_CX_RAM_BYTES;
#ifdef PN_LAUNCH_ANIMATION
    struct pnla_host animation={0};
    struct pnla_ops animation_ops;
    setup_animation(&animation,&animation_ops,ram,(uint32_t)__builtin_frame_address(0)+16u);
#endif
    uint8_t boot_context[PN_BOOT_CONTEXT_BYTES];
    if (!cx && !capture_boot_context(boot_context, ram)) {
        error_message("The original Boot1/Boot2 handoff is not safely preservable."); return 1;
    }
    uint32_t journal_started = 0, journal_error = 0, journal_detail = 0, journal_observed = 0;
    uint8_t *scratch = pn_malloc(10240 + PN_EXTRA_CHOICES), *payload = 0;
    PN_FILE *f = 0; char path[256]; uint8_t header[128];
    if (!scratch) { error = "Not enough memory for validation."; goto out; }
    if(!cx)copy(scratch + 8192, boot_context, PN_BOOT_CONTEXT_BYTES);
#ifdef PN_LAUNCH_NEST
#ifdef PN_UNIFIED
    char native[128];
    if(cx){
        if(pn_cx_roots(argv[0],native,(void *)(scratch+8192+PN_NEST_CONTEXT_OFFSET))){
            error="Cannot resolve the launcher directory.";goto out;
        }
    }else
#endif
    if(pnnest_launcher_capture31((struct pnnest_handoff *)(scratch+8192+PN_NEST_CONTEXT_OFFSET),
        PN_NEST_CONTEXT_OFFSET+PN_NEST_CONTEXT_BYTES,argv[0],signature)) {
        error="Nest source and Documents paths could not be verified.";goto out;
    }
#endif
    struct pn_legacy_lcd_boot *display =
        (struct pn_legacy_lcd_boot *)(scratch + 8192 + PN_LCD_BOOT_OFFSET);
    struct pn_platform_identity *platform_identity =
        (struct pn_platform_identity *)(scratch + 8192 + PN_PLATFORM_IDENTITY_OFFSET);
    if (!cx && !manufacturing(host, scratch, display,platform_identity)) { error = "Manufacturing, memory, display or partition layout is outside this image's hardware profile."; goto out; }
#ifdef PN_DISK_FAMILY
    _Static_assert(0x310u+PN_BOOT_IDENTITY_BYTES==PN_DISK_SLOT &&
                   PN_DISK_SLOT+2==PN_LCD_BOOT_OFFSET,"capacity handoff padding");
    animation.scratch=(uint32_t)scratch;
    struct pn_disk_progress ui={.draw=setup_frame,.menu=setup_menu,.owner=&animation,.ops=&animation_ops};
    const volatile uint16_t *keys=journal_mmio_mapping(0x900e0000u,ram)?
        (const volatile uint16_t *)0x900e0014u:0;
#ifdef PN_UNIFIED
    ui.cx=cx;
    ui.product=host?host->product:0;
    pn_describe_host(&ui,signature,cx?0:platform_identity);
    if(cx)ui.describe=describe_on_demand;
#endif
    ui.force_menu=0;
#ifdef PN_WARM
    ui.switch_choices=(void*)(scratch+10240);
#endif
    struct pnnest_handoff *roots=(struct pnnest_handoff *)(scratch+8192+PN_NEST_CONTEXT_OFFSET);
select_instance:;
    int slot=pn_disk_select(0,scratch,roots,&ui);
    if(slot<0){setup_close(&animation);pn_free(scratch);return 0;}
#ifdef PN_UNIFIED
    if(cx){
        uint32_t nand_id=0;
        int rc=pn_cx_launch(native,&ui,scratch,roots,&nand_id);
        setup_close(&animation);
        if(rc==PN_BACK_TO_MENU){ui.force_menu=1;goto select_instance;}
        pn_free(scratch);
        return pn_cx_status(rc,nand_id);
    }
#endif
    if(ui.force_menu)keys=0;
    const uint8_t *volume=pn_disk_id[slot];
    uint32_t volume_bytes=rd32(volume+20);
#else
    const uint8_t *volume=pn_resource_sha;
    uint32_t volume_bytes=PN_RESOURCE_BYTES;
#endif
#ifdef PN_LAUNCH_CM31_SERVICE
    /* The PRG is entered with IRQ/FIQ masked. The original Charge task
     * cannot run during payload I/O and hashing. Stop only the CM enable
     * before that interval; the stock task owns all refusal recovery. */
    int power=journal_mmio_mapping(0x90000150u,ram)?
        pncm31_launcher_check(scratch,platform_identity,identity_span):PN_POWER_PENDING;
    if(power!=PN_POWER_READY){
        if(power==PN_POWER_LOW)error="Battery low. Charge before starting.";
        else if(power==PN_POWER_BUSY)error="Charger busy. Unplug USB and try again.";
        else error="Battery monitor not ready. Wait in the original OS and try again.";
        goto out;
    }
#endif
#ifdef PN_LAUNCH_ANIMATION
    animation.scratch=(uint32_t)scratch;
#endif
    if (!journal_mmio_mapping(PN_STAGE_RECORD_ADDRESS, ram) ||
        !journal_mmio_mapping(0x900b0000u, ram) ||
        !journal_mmio_mapping(0x900d0000u, ram)) {
        error = "Diagnostic MMIO mappings are unsuitable. No handoff attempted."; goto out;
    }
    if (!pn_stage_begin()) {
        error = "Diagnostic record could not be committed. No handoff attempted."; goto out;
    }
    journal_started = 1; journal_error = 1;
    pn_stage_note(PN_STAGE_FILE_HEADER, 0, 0);
#ifdef PN_UNIFIED
    const uint8_t *stage=pn_sram_blob;
    uint32_t stage_bytes=(uint32_t)(pn_sram_blob_end-pn_sram_blob);
    uint32_t bytes=pn_boot_length(&ui);
    if(bytes<146 || bytes>=0x700000u-PN_EXTRA_BYTES) {error="Missing or incompatible OS or runtime.";goto out;}
    payload=pn_malloc(bytes+PN_EXTRA_BYTES);
    if(!payload || !pn_range((uint32_t)payload,bytes+PN_EXTRA_BYTES,PN_RAM_BASE,ram)){
        error="Not enough memory for the compressed OS.";goto out;
    }
    pn_stage_note(PN_STAGE_FILE_INPUT,bytes,0);
    pn_image_begin(&ui,payload,bytes);
    if(pn_read_boot(&ui,payload,bytes)){
        error="Cannot load this OS and runtime together.";goto out;
    }
#ifdef PN_WARM
    if(!pw_seed(payload+bytes,&ui,stage,stage_bytes)){error="Invalid switch entry.";goto out;}
#endif
    ANIMATION(PNLA_PAYLOAD_HASH,bytes-128,bytes-128);
    (void)keys;(void)boot_key;(void)header;
#else
#ifdef PN_DISK_FAMILY
    f = pn_fopen(ui.payload, "rb");
    if (!f) {error="Cannot open selected payload. Hold [EE] to select another.";goto out;}
#else
    if (!sibling(path, argv[0], "payload.pncz.tns")) { error = "Launcher path is invalid."; goto out; }
    f = pn_fopen(path, "rb"); if (!f) goto out;
#endif
    const uint8_t *stage=pn_sram_blob;
    uint32_t stage_bytes=(uint32_t)(pn_sram_blob_end-pn_sram_blob);
    if (pn_fread(header, 1, 128, f) != 128) {error="Incomplete image header.";goto out;}
    if (!same(header, pn_expected_header, 128)) {
#ifdef PN_OTHER_BASE
        /* Keep the exact decoder and resident layout paired with each
         * supported image. Copy only the selected decoder into SRAM. */
        if(same(header,pn_other_header,128)){
            stage=pn_other_blob;
            stage_bytes=(uint32_t)(pn_other_blob_end-pn_other_blob);
        }else
#endif
        {error="Incompatible payload. Hold [EE] to choose another.";goto out;}
    }
    uint32_t bytes = rd32(header + 12) + 128;
    if (bytes >= 0x700000 || bytes < 146) { error = "Compressed image size is invalid."; goto out; }
    journal_error = 2;
    pn_stage_note(PN_STAGE_FILE_INPUT, bytes, 0);
    payload = pn_malloc(bytes);
    if (!payload || !pn_range((uint32_t)payload, bytes, PN_RAM_BASE, ram)) {
        error = "Not enough contiguous memory. Close documents and try again."; goto out;
    }
#ifdef PN_LAUNCH_ANIMATION
    start_image(&animation,&animation_ops,payload,bytes);
#endif
    copy(payload, header, 128);
#ifdef PN_LAUNCH_ANIMATION
#ifdef PN_PAIRED_DECODE
    /* Catch short or damaged transfers while the original OS can still
     * report them. Hash the final relocated input once in SRAM against the
     * embedded build header, before decoding any part of the stream. */
    uint32_t payload_crc=0;
#endif
    ANIMATION(PNLA_PAYLOAD_READ,128,bytes);
#ifdef PN_DISK_FAMILY
    if(keys)pn_boot_hint(&animation.state,1);
#endif
    for (uint32_t done=128;;) {
#ifdef PN_DISK_FAMILY
        if(boot_key(keys)){
            /* Release the old stream before browsing or creating another
             * volume. A new selection restarts both input and CRC. */
            int closed=pn_fclose(f);f=0;
            if(closed){error="Image file close failed.";goto out;}
            animation.payload=0;animation.payload_bytes=0;
            pn_free(payload);payload=0;
            ui.force_menu=1;keys=0;
            goto select_instance;
        }
#endif
        if(done==bytes)break;
        uint32_t n=bytes-done;if(n>65536u)n=65536u;
        if (pn_fread(payload+done,1,n,f)!=n) {error="Compressed image read was incomplete.";goto out;}
#ifdef PN_PAIRED_DECODE
        payload_crc=pncp_crc32_extend(payload_crc,payload+done,n);
#endif
        done+=n;ANIMATION(PNLA_PAYLOAD_READ,done,bytes);
    }
#ifdef PN_DISK_FAMILY
    if(keys)pn_boot_hint(&animation.state,0);
#endif
#else
    if (pn_fread(payload+128,1,bytes-128,f)!=bytes-128) {error="Compressed image read was incomplete.";goto out;}
#endif
    uint8_t extra;
    if (pn_fread(&extra, 1, 1, f) != 0) {
#ifdef PN_DISK_FAMILY
        /* Installed W22 has no trailer. W23 skips the entire setup dictionary. */
        if(!pn_disk_tail(f,bytes))
#endif
        {error="Unexpected payload length.";goto out;}
    }
    /* fread returns zero on error as well as EOF. Refuse a failed final
     * read before using the payload or handing off the original volume. */
    if (pn_ferror(f)) { error = "Could not verify the end of payload.pncz.tns. Check the file in the original OS."; goto out; }
    if (pn_fclose(f)) { f = 0; error = "Image file close failed."; goto out; } f = 0;
    journal_error = 3;
    pn_stage_note(PN_STAGE_FILE_HASH, bytes, 0);
    ANIMATION(PNLA_PAYLOAD_HASH,0,bytes-128);
#ifdef PN_PAIRED_DECODE
    if (payload_crc != rd32(header + 36)) {
#else
    uint8_t hash[32];
    uint32_t payload_crc = digest(payload + 128, bytes - 128, hash
#ifdef PN_LAUNCH_ANIMATION
           ,&animation.state
#endif
           );
    if (!same(hash, header + 72, 32) || payload_crc != rd32(header + 36)) {
#endif
        error = "Compressed image integrity check failed."; goto out;
    }
#endif
    journal_error = 4;
    pn_stage_note(PN_STAGE_RESOURCE, volume_bytes, 0);
    ANIMATION(PNLA_CONTAINER,0,volume_bytes);
#ifdef PN_DISK_FAMILY
    int prepared = PN_PREPARE_RESOURCES(ui.live, scratch, volume_bytes, volume);
#else
    int prepared = PN_PREPARE_RESOURCES(argv[0], scratch, volume_bytes, volume);
#endif
    if (prepared) { journal_detail = (uint32_t)prepared; error = pn_resource_error(prepared); goto out; }
#ifdef PN_LAUNCH_NEST
    /* Ordinary stock filesystem ownership still applies here. Only after
     * payload/resource validation, ensure the selected disk's queue
     * is inside the actual Documents root. Existing directories are read-only
     * checks; type/I/O failures stop before any handoff or guest execution. */
#ifdef PN_DISK_FAMILY
    int nest_setup=pnnest_instance31(roots,ui.disk_name);
    if(!nest_setup)nest_setup=pnnest_setup_capacity31(roots);
    uint8_t token=(uint8_t)(slot+1);
    scratch[8192+PN_DISK_SLOT]=token;
    scratch[8192+PN_DISK_SLOT+1]=(uint8_t)~token;
#else
    int nest_setup=pnnest_setup_capacity31((const struct pnnest_handoff *)(scratch+8192+PN_NEST_CONTEXT_OFFSET));
#endif
    if(nest_setup) {
        journal_detail=(uint32_t)nest_setup;
        error=nest_setup==-6107?"There is not enough space to prepare the Nest folder.":
            nest_setup==-6104?"The Nest folder name is occupied by another item type.":
            "The Nest folder could not be safely prepared inside Documents.";
        goto out;
    }
#endif
    journal_error = 5;
    pn_stage_note(PN_STAGE_MEMORY_GUARDS, (uint32_t)payload, bytes);
    ANIMATION(PNLA_MEMORY,0,0);
    if (!stage_bytes || (stage_bytes & 3u) || stage_bytes > PN_SRAM_STATIC_LIMIT - PN_SRAM_STAGE) {
        journal_detail = PN_MEMORY_STAGE_SIZE; journal_observed = stage_bytes;
    } else if (!pn_transition_memory_safe((uint32_t)_start,
                                         (uint32_t)(__image_end - _start),
                                         (uint32_t)scratch, ram)) {
        /* The ordinary error report captures a bounded, read-only repeat of
         * the failed transition guard, not a guest-memory observation probe. */
        journal_detail = pn_transition_memory_reason((uint32_t)_start,
            (uint32_t)(__image_end - _start), (uint32_t)scratch, ram, &journal_observed);
        if (!journal_detail) journal_detail = PN_MEMORY_REPEAT_CHECK_CHANGED;
    } else if (!identity_span((uint32_t)payload, bytes+PN_EXTRA_BYTES, ram)) {
        journal_detail = PN_MEMORY_PAYLOAD_IDENTITY; journal_observed = (uint32_t)payload;
    } else if (!identity_span((uint32_t)_start, (uint32_t)(__image_end - _start), ram)) {
        journal_detail = PN_MEMORY_IMAGE_IDENTITY; journal_observed = (uint32_t)_start;
    } else if (!identity_span(PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES, ram)) {
        journal_detail = PN_MEMORY_SRAM_IDENTITY; journal_observed = PN_SRAM_STAGE;
    } else if (!identity_span((uint32_t)scratch, 10240, ram)) {
        journal_detail = PN_MEMORY_SCRATCH_IDENTITY; journal_observed = (uint32_t)scratch;
    } else if (!identity_span(PN_BOOT_CONTEXT_SRAM, PN_BOOT_CONTEXT_BYTES, ram)) {
        journal_detail = PN_MEMORY_CONTEXT_IDENTITY; journal_observed = PN_BOOT_CONTEXT_SRAM;
    }
    if (journal_detail) {
        error = "Memory mappings are not suitable for a safe RAM handoff."; goto out;
    }
#ifdef PN_DISK_FAMILY
    /* A full volume can still boot. Preferences are advisory. */
    (void)pn_disk_remember(&ui);
#endif
    uint32_t adc_active = host->adc_active ? *(volatile uint32_t *)host->adc_active : 0;
    if (adc_active) {
        journal_detail = PN_MEMORY_ADC_ACTIVE;
        journal_observed = adc_active;
        error = "An ADC operation is active. Return to the original OS and try again."; goto out;
    }
    journal_error = 6;
    pn_stage_note(PN_STAGE_DISPLAY_CAPTURE, 0, 0);
    ANIMATION(PNLA_DISPLAY,0,0);
    if (!capture_display(display, ram)) {
        error = "The original display configuration is not safely preservable."; goto out;
    }
    struct pn_compressed_handoff handoff = {(uint32_t)payload, bytes,
        (uint32_t)stage, stage_bytes, host->model, (uint32_t)(scratch + 8192)};
    struct pn_quiesce_diagnostic *diagnostic =
        (struct pn_quiesce_diagnostic *)(scratch + PN_DIAGNOSTIC_OFFSET);
    journal_error = 0;
    ANIMATION(PNLA_HANDOFF,1,1);
    /* Keep the live frame and backup through reversible preflight.
     * Success never returns and replaces the whole stock address space.
     * On failure the live owner is restored before the single out: path
     * validates the frame, restores it and frees the backup exactly once. */
    int result = pn_compressed_enter(&handoff, diagnostic);
    pn_stage_failure(PN_STAGE_ERROR_PREFLIGHT, (uint32_t)result, diagnostic->reason);
    /* path[256] is no longer used as a filename. Keep the formatted message
     * inside error_message's 159-character body limit; no new heap allocation. */
    format_device_error(path, 160, result, diagnostic);
    error = path;

out:
#ifdef PN_LAUNCH_ANIMATION
    pnla_failure(&animation.state,PN_STAGE_ERROR_HOST_FILE+journal_error);
    pnla_restore(&animation.state);
    if (animation.backup) {pn_free(animation.backup);animation.backup=0;}
#endif
    if (journal_started && journal_error)
        pn_stage_failure(PN_STAGE_ERROR_HOST_FILE + journal_error, journal_detail, journal_observed);
    if (f) pn_fclose(f);
    if (payload) pn_free(payload);
    if (scratch) pn_free(scratch);
    error_message(error);
    return 1;
}
