/* SPDX-License-Identifier: MIT
 * CM-only conservative ownership window. The exact original CM firmware
 * preserves this prefix around its ROM-service calls. That is an observed
 * firmware-use boundary, NOT a measurement of physical SRAM capacity or a
 * statement that the region is free while the original OS is running.
 *
 * After successful quiesce, all reads still needed from the old OS are in
 * guarded DRAM. Both complete pattern passes and copied-byte verification
 * must succeed before this SRAM stack or code is used. One extent governs
 * preflight permissions/table exclusion, verification, maintenance and clear.
 * Pure integer macros are shared by C, assembly and the preprocessed linker.
 */
#ifndef PN_SRAM_LAYOUT_H
#define PN_SRAM_LAYOUT_H
#define PN_SRAM_WORK_BASE 0xa4000000
#define PN_SRAM_WORK_BYTES 0x00013800
#define PN_SRAM_WORK_END 0xa4013800
#define PN_SRAM_STAGE 0xa4000000
#define PN_SRAM_STATIC_LIMIT 0xa400d000
#define PN_SRAM_STACK 0xa400f000
#define PN_SRAM_STACK_BYTES 0x00002000
#define PN_SRAM_STATUS 0xa400f000
#define PN_SRAM_STATUS_BYTES 0x00000100
#define PN_BOOT_CONTEXT_SRAM 0xa400f800
#define PN_BOOT_CONTEXT_BYTES 0x000004e0
#ifdef PN_LAUNCH_NEST
#undef PN_BOOT_CONTEXT_BYTES
#define PN_BOOT_CONTEXT_BYTES 0x00000700
#endif
#define PN_NEST_CONTEXT_OFFSET 0x000004e0
#define PN_NEST_CONTEXT_BYTES 0x00000220
#define PN_BOOT_RECORD 0xa4012eb0
#define PN_BOOT_RECORD_BYTES 0x00000200
#define PN_BOOT_CONTEXT_DRAM 0x11800100
#define PN_FINAL_TRAMPOLINE 0x11800000
#endif
