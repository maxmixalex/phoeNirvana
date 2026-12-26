/* SPDX-License-Identifier: MIT */
#include "pn_stage_record.h"
#include "pn_stage_build.h"
#include "pn_sram_layout.h"
.syntax unified
.macro STAGE_NOTE value
#ifndef PN_CX_RETAINED
    push {r0-r3,r12,lr}
    mov r0, #\value
    mov r1, #0
    mov r2, #0
    bl pn_stage_note
    pop {r0-r3,r12,lr}
#endif
.endm
.cpu arm926ej-s
.arm
.section .start,"ax",%progbits
.global pn_compressed_sram
.type pn_compressed_sram,%function
pn_compressed_sram:
    ldr sp, =PN_SRAM_STACK
    mov r4, r0
    mov r5, r1
    mov r6, r2
    STAGE_NOTE PN_STAGE_SRAM_ENTRY
    /* This entry is reached with the original M/C/I control bits. The host
     * copied and synchronized this entire immutable SRAM image first. */
    STAGE_NOTE PN_STAGE_CACHE_CLEAN_BEGIN
3:  mrc p15,0,pc,c7,c10,3
    bne 3b
    /* Stage 14 truthfully records the completed preliminary clean. Its C
     * helper can dirty the SRAM stack again, so it MUST precede a second,
     * final clean. It does not claim the final transition is complete. */
    STAGE_NOTE PN_STAGE_CACHE_CLEAN_DONE
.global pn_sram_final_clean_begin
pn_sram_final_clean_begin:
4:  mrc p15,0,pc,c7,c10,3
    bne 4b
    /* No calls, stack access or stores occur from this final clean through
     * the physical continuation. Preserve all unrelated c1 bits. */
    mov r0, #0
    mcr p15,0,r0,c7,c10,4
    mrc p15,0,r1,c1,c0,0
    bic r1,r1,#5
    bic r1,r1,#0x1000
    bic r1,r1,#0x2000
    bic r1,r1,#0x8000 /* ARMv5 L4=0. */
.global pn_sram_control_write
pn_sram_control_write:
    mcr p15,0,r1,c1,c0,0
    nop
    nop
    nop
    /* M/C/I off; IRQ/FIQ masked; r4-r6 preserved. No call/store/stack.
     * Invalidate all 4,194,304 1 KiB MVAs including preserved entries. */
.global pn_reconciled_translation_clear_begin
pn_reconciled_translation_clear_begin:
    mcr p15,0,r0,c10,c0,0
    mcr p15,0,r0,c13,c0,0
9:  mcr p15,0,r0,c8,c7,1
    adds r0,r0,#0x400
    bne 9b
.global pn_reconciled_translation_clear_end
pn_reconciled_translation_clear_end:
    mcr p15,0,r0,c8,c7,0
    mcr p15,0,r0,c7,c7,0
    b pn_sram_physical_continue
.global pn_sram_physical_continue
pn_sram_physical_continue:
    STAGE_NOTE PN_STAGE_MMU_CACHES_OFF
    ldr r0, =__bss_start
    ldr r1, =__bss_end
    mov r2, #0
1:  cmp r0, r1
    strlo r2, [r0], #4
    blo 1b
    STAGE_NOTE PN_STAGE_SRAM_BSS_READY
    mov r0, r4
    mov r1, r5
    mov r2, r6
    bl pn_compressed_sram_main
2:  b 2b
.size pn_compressed_sram, .-pn_compressed_sram

/* ARM926EJ-S permits ICache with MMU disabled (DDI0198E, section 4.3).
 * The entry stub has already cleaned DCache, disabled M/C/I and completed
 * the SRAM copy.  No code bytes are modified while this temporary I bit is
 * set.  Return the exact entry control word, including its reserved SBO bits.
 * A nonsequential instruction fetch flushes the ARM926 prefetch buffer
 * (section 7.1.2); BX supplies that synchronization after each c1 write.
 * Do not substitute the c7,c5,4 operation from other ARM implementations.
 */
.section .text.pn_compressed_icache_enable,"ax",%progbits
.global pn_compressed_icache_enable
.type pn_compressed_icache_enable,%function
pn_compressed_icache_enable:
    mrc p15,0,r0,c1,c0,0
    mov r2, #0
    mcr p15,0,r2,c7,c10,4
    mcr p15,0,r2,c7,c5,0
    orr r1,r0,#0x1000
    mcr p15,0,r1,c1,c0,0
    nop
    nop
    nop
    bx lr
.size pn_compressed_icache_enable, .-pn_compressed_icache_enable

/* r0 is the exact control word returned above.  Restore it before any final
 * DRAM trampoline copy/execution or explicit watchdog recovery.  DCache and
 * the MMU remain in their entry state; no c9/c15 or clock state is changed.
 */
.section .text.pn_compressed_icache_restore,"ax",%progbits
.global pn_compressed_icache_restore
.type pn_compressed_icache_restore,%function
pn_compressed_icache_restore:
    mcr p15,0,r0,c1,c0,0
    nop
    nop
    nop
    mov r1, #0
    mcr p15,0,r1,c7,c10,4
    mcr p15,0,r1,c7,c5,0
    bx lr
.size pn_compressed_icache_restore, .-pn_compressed_icache_restore

/* This entire position-independent fragment, including its literal pool, is
 * copied to DRAM. It never uses the old SRAM stack or returns to its caller.
 * r0 = new stack, r1 = entry. */
.section .text.pn_compressed_final,"ax",%progbits
.global pn_compressed_final_begin
.global pn_compressed_final_end
.type pn_compressed_final_begin,%function
pn_compressed_final_begin:
    mov sp, r0
    mov r12, r1
    /* This executes at the copied DRAM address. The SRAM helper still exists
     * until the clear below. It validates the existing build/CRC before
     * committing a complete new sample; a corrupt record is never repaired.
     * The exact header stack is at RAM end; this small call stack lies above
     * the already-consumed compressed input. No old OS stack is reused. */
    push {r0-r3,r12,lr}
    mov r2, r0
    mov r1, r12
    mov r0, #PN_STAGE_FINAL_TRAMPOLINE_ENTERED
    ldr r3, =pn_stage_note
    blx r3
    pop {r0-r3,r12,lr}
    ldr r4, =PN_SRAM_WORK_BASE
    ldr r5, =PN_SRAM_WORK_BYTES
    mov r0, #0
3:  str r0, [r4], #4
    subs r5, r5, #4
    bne 3b
    /* Restore the fixed OEM boot record only after the entire owned window
     * has been cleared. Its original bytes were captured into DRAM before
     * quiesce and preserved through both destructive pattern passes. */
    ldr r4, =PN_BOOT_RECORD
    ldr r5, =PN_BOOT_CONTEXT_DRAM
    mov r6, #PN_BOOT_RECORD_BYTES
4:  ldr r7, [r5], #4
    str r7, [r4], #4
    subs r6, r6, #4
    bne 4b
    mcr p15,0,r0,c7,c10,4
    mcr p15,0,r0,c7,c7,0
    mcr p15,0,r0,c8,c7,0
    mov r1, #0
    mov r2, #0
    mov r3, #0
    bx r12
    .ltorg
pn_compressed_final_end:
.size pn_compressed_final_begin, .-pn_compressed_final_begin
.section .note.GNU-stack,"",%progbits

#if defined(PN_CACHED_DECODE) || (defined(PN_LAUNCH_CM31_SERVICE) && defined(PN_DECODE_ANIMATION))
/* DDI0198D sections 3.6 and 4. All VAs retain their original PA.
 * IRQ/FIQ excluded by the SRAM entry. No DACR domain manager access.
 * The first four argument registers pass directly to the decoder.
 * No stack access between the last clean and disabling translation. */
.section .text.pn_cm_decode_cached,"ax",%progbits
.global pn_cm_decode_cached
.type pn_cm_decode_cached,%function
pn_cm_decode_cached:
    push {r4-r8,lr}
    mrc p15,0,r4,c1,c0,0
    mrc p15,0,r5,c2,c0,0
    mrc p15,0,r6,c3,c0,0
    mov r7,#0
    mcr p15,0,r7,c7,c10,4
    mcr p15,0,r7,c7,c6,0
    ldr r8,=0x11840000
    mcr p15,0,r8,c2,c0,0
    mov r8,#1
    mcr p15,0,r8,c3,c0,0
    mcr p15,0,r7,c8,c7,0
    orr r8,r4,#5
    mcr p15,0,r8,c1,c0,0
    b 1f
1:  bl pncp_decode
2:  mrc p15,0,pc,c7,c14,3
    bne 2b
    mcr p15,0,r7,c7,c10,4
    mcr p15,0,r4,c1,c0,0
    b 3f
3:  mcr p15,0,r5,c2,c0,0
    mcr p15,0,r6,c3,c0,0
    mcr p15,0,r7,c8,c7,0
    pop {r4-r8,pc}
.size pn_cm_decode_cached,.-pn_cm_decode_cached
.ltorg
#endif
