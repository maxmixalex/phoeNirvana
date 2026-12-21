/* SPDX-License-Identifier: MIT */
#ifndef PN_COMPRESSED_LAUNCH_H
#define PN_COMPRESSED_LAUNCH_H
#include <stdint.h>
#include "pn_sram_layout.h"
#define PN_TRANSITION_STACK_BYTES 8192u
#define PN_TRANSITION_STACK_MIN_BYTES (PN_TRANSITION_STACK_BYTES - 4u)
#define PN_BOOT_IDENTITY_BYTES 270u
struct pn_compressed_handoff {
    uint32_t source, source_bytes, stage_source, stage_bytes, model, boot_context;
};

/* Pre-quiesce guard detail0 values for error 0x1105; detail1 is the checked
 * range start, descriptor/table address, size, or active-controller value.
 * These are software checks, not a live page-table dump or boot authority. */
enum pn_memory_guard_reason {
    PN_MEMORY_IMAGE_RANGE = 1,
    PN_MEMORY_SCRATCH_ALIGNMENT = 2,
    PN_MEMORY_SCRATCH_RANGE = 3,
    PN_MEMORY_IMAGE_STACK_OVERLAP = 4,
    PN_MEMORY_L1_RANGE = 5,
    PN_MEMORY_L1_WRITE_OVERLAP = 6,
    PN_MEMORY_L1_IDENTITY = 7,
    PN_MEMORY_COARSE_WRITE_OVERLAP = 8,
    PN_MEMORY_FINE_WRITE_OVERLAP = 9,
    PN_MEMORY_STACK_WRITE_MAPPING = 10,
    PN_MEMORY_CONTEXT_WRITE_MAPPING = 11,
    PN_MEMORY_SRAM_WRITE_MAPPING = 12,
    PN_MEMORY_STAGE_SIZE = 13,
    PN_MEMORY_PAYLOAD_IDENTITY = 14,
    PN_MEMORY_IMAGE_IDENTITY = 15,
    PN_MEMORY_SRAM_IDENTITY = 16,
    PN_MEMORY_SCRATCH_IDENTITY = 17,
    PN_MEMORY_CONTEXT_IDENTITY = 18,
    PN_MEMORY_ADC_ACTIVE = 19,
    PN_MEMORY_REPEAT_CHECK_CHANGED = 20
};

#define PN_QUIESCE_DIAG_VERSION 2u
enum pn_quiesce_diag_valid {
    PN_QDIAG_ASIC = 1u << 0,
    PN_QDIAG_MEMC = 1u << 1,
    PN_QDIAG_ADC_ACTIVE = 1u << 2,
    PN_QDIAG_ADC_CRC = 1u << 3,
    PN_QDIAG_GATES = 1u << 4,
    PN_QDIAG_ADC_CHANNEL = 1u << 5,
    PN_QDIAG_NAND_STATUS = 1u << 6,
    PN_QDIAG_NAND_CRC = 1u << 7,
    PN_QDIAG_NAND_ID = 1u << 8,
    PN_QDIAG_READID_DELAY = 1u << 9,
    PN_QDIAG_USB_CLOCK = 1u << 10
};
enum pn_quiesce_diag_reason {
    PN_QREASON_NONE = 0,
    PN_QREASON_ASIC_FAMILY = 1,
    PN_QREASON_NAND_INITIAL = 2,
    PN_QREASON_OS_PROFILE = 3,
    PN_QREASON_ADC_ACTIVE = 4,
    PN_QREASON_ADC_CRC = 5,
    PN_QREASON_ADC_GATES = 6,
    PN_QREASON_ADC_CHANNEL = 7,
    PN_QREASON_NAND_LOWPOWER = 8,
    PN_QREASON_NAND_STATUS_FAIL = 9,
    PN_QREASON_NAND_STATUS_TIMEOUT = 10,
    PN_QREASON_NAND_CRC = 11,
    PN_QREASON_NAND_ID = 12,
    PN_QREASON_READID_DELAY = 13,
    PN_QREASON_USB_CLOCK = 14,
    PN_QREASON_LCD_PREFLIGHT = 15,
    PN_QREASON_CM31_POWER_CAPTURE = 16
};
/* Fixed, per-attempt observations in caller-owned scratch memory. Clear the
 * record at each entry; set each valid bit only
 * after capturing its associated fields. ADC channel fields describe the
 * first non-idle channel: offsets +0 command, +8 count and +12 destination.
 * MEMC is the latest actual pre-STATUS observation, absent on ADC refusals.
 * NAND status is valid only after the actual STATUS operation was performed.
 * No new hardware access is implied or authorized by this diagnostic ABI. */
struct pn_quiesce_diagnostic {
    uint32_t version, valid_mask, reason;
    uint32_t raw_asic, raw_memc_status, nand_status;
    uint32_t adc_active, adc_crc_actual, adc_crc_expected;
    uint32_t gate18, gate20;
    uint32_t channel, channel_command, channel_count, channel_destination;
    uint32_t nand_crc_actual, nand_crc_expected;
    uint32_t nand_id, delay_start, delay_end, usb_ready, usb_port;
};
/* Returns only if a pre-handoff device check fails. The caller owns the
 * diagnostic record; no mutable global state is required by this ABI. */
int pn_compressed_enter(const struct pn_compressed_handoff *handoff,
                        struct pn_quiesce_diagnostic *diagnostic);
int pn_quiesce(struct pn_quiesce_diagnostic *diagnostic, uint32_t model);
#ifdef PN_LAUNCH_CM31_SERVICE
enum { PN_POWER_PENDING, PN_POWER_READY, PN_POWER_LOW, PN_POWER_BUSY };
int pncm31_launcher_check(void *scratch,const void *platform,
                          int (*mapped)(uint32_t,uint32_t,uint32_t));
int pncm31_launcher_quiet(void *scratch,const void *platform,
                           int (*mapped)(uint32_t,uint32_t,uint32_t));
int pncm31_launcher_capture(uint8_t *context,struct pn_quiesce_diagnostic *diagnostic);
void pncm31_launcher_pause_charge(void);
#endif
/* Called after quiesce on retired DRAM scratch below the saved context. */
int pn_prepare_sram_transition(uint32_t context_source, uint32_t stage_source,
                               uint32_t stage_bytes);
#endif
