/* SPDX-License-Identifier: MIT
 * Retained boot diagnostic ABI. Records are observations, never boot authority.
 */
#ifndef PN_STAGE_RECORD_H
#define PN_STAGE_RECORD_H
#define PN_STAGE_PREPARED 1
#define PN_STAGE_ENTER_MASKED 2
#define PN_STAGE_QUIESCE_PREFLIGHT 3
#define PN_STAGE_LCD_START 4
#define PN_STAGE_LCD_FRAME_COMPLETE 5
#define PN_STAGE_LCD_OFF 6
#define PN_STAGE_USB0 7
#define PN_STAGE_USB1 8
#define PN_STAGE_USB_DRAINED 9
#define PN_STAGE_NAND_FINAL_STATUS 10
#define PN_STAGE_NAND_RESET 11
#define PN_STAGE_QUIESCE_DONE 12
/* v11 copies context/code and enters SRAM before these cache markers.
 * 14 records a preliminary clean; its helper is followed by a second final
 * no-call/no-store clean and control transition before marker 15. */
#define PN_STAGE_CACHE_CLEAN_BEGIN 13
#define PN_STAGE_CACHE_CLEAN_DONE 14
#define PN_STAGE_MMU_CACHES_OFF 15
#define PN_STAGE_CONTEXT_COPIED 16
#define PN_STAGE_SRAM_COPIED 17
#define PN_STAGE_SRAM_ENTRY 18
#define PN_STAGE_SRAM_BSS_READY 19
#define PN_STAGE_SRAM_ICACHE_ON 20
#define PN_STAGE_BOOT_API_VALID 21
#define PN_STAGE_INPUT_COPY_BEGIN 22
#define PN_STAGE_INPUT_COPIED 23
#define PN_STAGE_DECODE_HEADER 24
#define PN_STAGE_PACKED_CRC 25
#define PN_STAGE_PACKED_SHA 26
#define PN_STAGE_LZMA 27
#define PN_STAGE_RAW_CRC 28
#define PN_STAGE_RAW_SHA 29
#define PN_STAGE_DECODE_VERIFIED 30
#define PN_STAGE_ICACHE_RESTORED 31
#define PN_STAGE_FINAL_COPY_READY 32
#define PN_STAGE_TRAMPOLINE_REQUESTED 33
#define PN_STAGE_FINAL_TRAMPOLINE_ENTERED 34
#define PN_STAGE_FILE_HEADER 35
#define PN_STAGE_FILE_INPUT 36
#define PN_STAGE_FILE_HASH 37
#define PN_STAGE_RESOURCE 38
#define PN_STAGE_MEMORY_GUARDS 39
#define PN_STAGE_DISPLAY_CAPTURE 40
#define PN_STAGE_DRAM_STACK_READY 41
#define PN_STAGE_SRAM_ACCESS_CHECK 42
#define PN_STAGE_OLD_ALIASES_CLEARED 43
#define PN_STAGE_SRAM_PATTERN0_VERIFIED 44
#define PN_STAGE_SRAM_PATTERN1_VERIFIED 45
#define PN_STAGE_SRAM_CONTENTS_VERIFIED 46
#define PN_STAGE_SRAM_STACK_READY 47
#define PN_STAGE_RUNTIME_ENTRY 48
#define PN_STAGE_RUNTIME_SHARED_FATAL 49
#define PN_STAGE_RUNTIME_NATIVE_ASSERT 50
#define PN_STAGE_RUNTIME_NATIVE_MONITOR 51
#define PN_STAGE_RUNTIME_LCD_ENTER 52
#define PN_STAGE_RUNTIME_LCD_READY 53
#define PN_STAGE_RUNTIME_NDLESS_ENTER 54
#define PN_STAGE_RUNTIME_NATIVE_ERROR 55
#define PN_STAGE_RUNTIME_NATIVE_DATA_ABORT 56
#define PN_STAGE_RUNTIME_FS_FAILURE 57
#define PN_STAGE_GUEST_START 58
#define PN_STAGE_GUEST_WATCH 59
#define PN_STAGE_GUEST_MOUNT 60
#define PN_STAGE_GUEST_IO 61
#define PN_STAGE_GUEST_WINDOW 62
#define PN_STAGE_GUEST_MOUNT_RETURN 63
#define PN_STAGE_GUEST_SAVES 64
#define PN_STAGE_GUEST_DOCUMENTS 65
#define PN_STAGE_GUEST_NEST 66
#define PN_STAGE_GUEST_UI 67
#define PN_STAGE_MAX 67
/* Stage56, matching build only: error0x540d encodes native error13.
 * word8=DFSR, word9=FAR, word10=saved r3, word11=saved r4,
 * word12=incoming ABT LR, word13=SPSR_abt (faulting execution status).
 * These are not C1/clock/timer/current CPSR. Stages52..55 are unchanged. */

#ifndef __ASSEMBLER__
#include <stdint.h>
#define PN_STAGE_MAGIC 0x54534e50u /* little-endian bytes PNST */
#define PN_STAGE_FORMAT 0x00400001u /* 64 bytes, version 1 */
#define PN_STAGE_WORDS 16u
#define PN_STAGE_BYTES 64u
struct pn_stage_record { uint32_t word[PN_STAGE_WORDS]; };
enum pn_stage_error {
    PN_STAGE_ERROR_PREFLIGHT = 0x1000,
    PN_STAGE_ERROR_HOST_FILE = 0x1100,
    PN_STAGE_ERROR_LCD_CLOCK = 0x2001,
    PN_STAGE_ERROR_LCD_STATE = 0x2002,
    PN_STAGE_ERROR_LCD_TX = 0x2003,
    PN_STAGE_ERROR_LCD_RX = 0x2004,
    PN_STAGE_ERROR_LCD_BUSY = 0x2005,
    PN_STAGE_ERROR_LCD_DELAY15 = 0x2006,
    PN_STAGE_ERROR_LCD_DELAY100 = 0x2007,
    PN_STAGE_ERROR_USB0 = 0x2100,
    PN_STAGE_ERROR_USB1 = 0x2101,
    PN_STAGE_ERROR_NAND_STATUS = 0x2200,
    PN_STAGE_ERROR_NAND_RESET = 0x2201,
    PN_STAGE_ERROR_SOURCE = 0x3001,
    PN_STAGE_ERROR_MODEL = 0x3002,
    PN_STAGE_ERROR_DECODE = 0x3003,
    PN_STAGE_ERROR_TRAMPOLINE = 0x3004,
    PN_STAGE_ERROR_ROM_API_POINTER = 0x3005,
    PN_STAGE_ERROR_ROM_API_ENTRY = 0x3006,
    PN_STAGE_ERROR_RUNTIME_BINDING = 0x3007,
    PN_STAGE_ERROR_RUNTIME_LCD = 0x5101,
    PN_STAGE_ERROR_RUNTIME_BACKLIGHT = 0x5102,
    PN_STAGE_ERROR_RUNTIME_SPI = 0x5103,
    PN_STAGE_ERROR_RUNTIME_NDLESS = 0x5104,
    PN_STAGE_ERROR_RUNTIME_USB_PMU = 0x5105,
    PN_STAGE_ERROR_RUNTIME_UNKNOWN_SHARED = 0x51ff,
    PN_STAGE_ERROR_RUNTIME_ASSERT = 0x5201,
    PN_STAGE_ERROR_RUNTIME_MONITOR = 0x5301,
    PN_STAGE_ERROR_RUNTIME_NATIVE_ERROR = 0x5401,
    PN_STAGE_ERROR_RUNTIME_DATA_ABORT = 0x540d,
    /* Low 16 bits are a word index into the named region; detail0/1 are
     * the expected/observed word, preserving address and both values. */
    /* v13 uses one CM work window; 0x41/0x43 remain unused. The index for
     * 0x42/0x44 starts at PN_SRAM_WORK_BASE, unlike earlier upper layouts.
     * A matching build tag is required before interpreting the address. */
    PN_STAGE_ERROR_SRAM_PATTERN0_WORK = 0x42000000,
    PN_STAGE_ERROR_SRAM_PATTERN1_WORK = 0x44000000,
    PN_STAGE_ERROR_SRAM_CONTEXT_COPY = 0x45000000,
    PN_STAGE_ERROR_SRAM_STAGE_COPY = 0x46000000
};
/* CRC32/IEEE over bytes 0..55; commit=(~CRC)|1. Zero is never committed.
 * Word 13 is CPSR. The final marker is committed from the DRAM trampoline
 * before clearing SRAM; it proves trampoline entry, not subsequent OS startup.
 */
uint32_t pn_stage_crc32(const struct pn_stage_record *record);
int pn_stage_record_valid(const struct pn_stage_record *record);
int pn_stage_record_matches_build(const struct pn_stage_record *record);
int pn_stage_begin(void);
void pn_stage_read(struct pn_stage_record *record);
#ifdef PN_CX_RETAINED
void pn_stage_publish(struct pn_stage_record *record);
#endif
void pn_stage_note(uint32_t stage, uint32_t detail0, uint32_t detail1);
void pn_stage_failure(uint32_t error, uint32_t detail0, uint32_t detail1);
#endif
#endif
