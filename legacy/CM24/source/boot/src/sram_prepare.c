/* SPDX-License-Identifier: MIT
 * A successful quiesce is irreversible. This helper uses only the retired
 * DRAM validation scratch as its stack; no SRAM stack is trusted until all
 * target words and the actual copied bytes have survived cache maintenance.
 */
#include "pn_compressed_launch.h"
#include "pn_stage_record.h"
#include "pn_watchdog_reset.h"

extern void pn_sram_discard_old_aliases(void);
extern void pn_sram_flush_written_targets(void);

_Static_assert((PN_BOOT_CONTEXT_SRAM & 31u) == 0 &&
               (PN_BOOT_CONTEXT_BYTES & 31u) == 0 &&
               (PN_SRAM_WORK_BASE & 31u) == 0 &&
               (PN_SRAM_WORK_BYTES & 31u) == 0, "complete cache-line targets");
_Static_assert(PN_BOOT_CONTEXT_BYTES / 4u <= 0xffffu &&
               PN_SRAM_WORK_BYTES / 4u <= 0xffffu, "error word index fits");
_Static_assert(PN_SRAM_WORK_BASE + PN_SRAM_WORK_BYTES == PN_SRAM_WORK_END &&
               PN_SRAM_STAGE >= PN_SRAM_WORK_BASE &&
               PN_SRAM_STATIC_LIMIT <= PN_SRAM_STACK - PN_SRAM_STACK_BYTES &&
               PN_SRAM_STACK == PN_SRAM_STATUS &&
               PN_SRAM_STATUS + PN_SRAM_STATUS_BYTES <= PN_BOOT_CONTEXT_SRAM &&
               PN_BOOT_CONTEXT_SRAM + PN_BOOT_CONTEXT_BYTES <= PN_BOOT_RECORD &&
               PN_BOOT_RECORD + PN_BOOT_RECORD_BYTES <= PN_SRAM_WORK_END,
               "complete CM SRAM layout must fit the verified ownership window");

static void mismatch(uint32_t error, uint32_t expected, uint32_t actual)
    __attribute__((noreturn));
static void mismatch(uint32_t error, uint32_t expected, uint32_t actual) {
    pn_stage_failure(error, expected, actual);
    /* Control registers retain their original state. Use existing recovery. */
    pn_watchdog_reset_original();
}

static uint32_t pattern(uint32_t address, uint32_t invert) {
    return address ^ 0x5a69c3d2u ^ invert;
}

static void write_pattern(uint32_t address, uint32_t bytes, uint32_t invert) {
    volatile uint32_t *p = (volatile uint32_t *)address;
    for (uint32_t n = 0; n < bytes / 4u; ++n)
        p[n] = pattern(address + n * 4u, invert);
}

static void verify_pattern(uint32_t address, uint32_t bytes, uint32_t invert,
                           uint32_t error_base) {
    const volatile uint32_t *p = (const volatile uint32_t *)address;
    for (uint32_t n = 0; n < bytes / 4u; ++n) {
        uint32_t expected = pattern(address + n * 4u, invert);
        uint32_t actual = p[n];
        if (actual != expected) mismatch(error_base | n, expected, actual);
    }
}

/* Preserve the prior byte-copy path. Word-pattern success alone does not
 * establish that the actual context/code copy succeeded. */
static void copy_bytes(uint32_t destination, uint32_t source, uint32_t bytes) {
    volatile uint8_t *d = (volatile uint8_t *)destination;
    const uint8_t *s = (const uint8_t *)source;
    for (uint32_t n = 0; n < bytes; ++n) d[n] = s[n];
}

static void verify_copy(uint32_t destination, uint32_t source, uint32_t bytes,
                        uint32_t error_base) {
    const volatile uint32_t *d = (const volatile uint32_t *)destination;
    const uint32_t *s = (const uint32_t *)source;
    for (uint32_t n = 0; n < bytes / 4u; ++n) {
        uint32_t expected = s[n], actual = d[n];
        if (actual != expected) mismatch(error_base | n, expected, actual);
    }
}

int pn_prepare_sram_transition(uint32_t context_source, uint32_t stage_source,
                               uint32_t stage_bytes) {
    pn_stage_note(PN_STAGE_SRAM_ACCESS_CHECK,
                  *(const volatile uint32_t *)0x900b0018u,
                  *(const volatile uint32_t *)0x900b0020u);
    /* ARM926 caches are virtually tagged. Clean/invalidate all old DCache
     * aliases before SRAM writes. The assembly helper has no call or memory
     * write between its final clean and the invalidation. */
    pn_sram_discard_old_aliases();
    pn_stage_note(PN_STAGE_OLD_ALIASES_CLEARED, 0, 0);
    for (uint32_t pass = 0; pass < 2; ++pass) {
        uint32_t invert = pass ? ~0u : 0u;
        /* Complete the entire window before any verification. This includes
         * code/BSS, stack/status, saved context and the final OEM boot-record
         * destination; physical aliases cannot pass a word-at-a-time test. */
        write_pattern(PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES, invert);
        pn_sram_flush_written_targets();
        verify_pattern(PN_SRAM_WORK_BASE, PN_SRAM_WORK_BYTES, invert,
                       pass ? PN_STAGE_ERROR_SRAM_PATTERN1_WORK :
                              PN_STAGE_ERROR_SRAM_PATTERN0_WORK);
        pn_stage_note(pass ? PN_STAGE_SRAM_PATTERN1_VERIFIED :
                             PN_STAGE_SRAM_PATTERN0_VERIFIED, 0, 0);
    }
    copy_bytes(PN_BOOT_CONTEXT_SRAM, context_source, PN_BOOT_CONTEXT_BYTES);
    pn_stage_note(PN_STAGE_CONTEXT_COPIED, 0, 0);
    copy_bytes(PN_SRAM_STAGE, stage_source, stage_bytes);
    pn_stage_note(PN_STAGE_SRAM_COPIED, 0, 0);
    pn_sram_flush_written_targets();
    verify_copy(PN_BOOT_CONTEXT_SRAM, context_source, PN_BOOT_CONTEXT_BYTES,
                PN_STAGE_ERROR_SRAM_CONTEXT_COPY);
    verify_copy(PN_SRAM_STAGE, stage_source, stage_bytes,
                PN_STAGE_ERROR_SRAM_STAGE_COPY);
    pn_stage_note(PN_STAGE_SRAM_CONTENTS_VERIFIED, 0, 0);
    return 0;
}
