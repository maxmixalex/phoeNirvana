/* SPDX-License-Identifier: MIT
 * The caller validates all identity mappings and complete SRAM stage bounds.
 * The device quiesce routine runs before any memory ownership changes.
 */
#include "pn_stage_record.h"
#include "pn_sram_layout.h"
.syntax unified
.macro STAGE_NOTE value
    push {r0-r3,r12,lr}
    mov r0, #\value
    mov r1, #0
    mov r2, #0
    bl pn_stage_note
    pop {r0-r3,r12,lr}
.endm
.cpu arm926ej-s
.arm
.section .text.pn_compressed_enter,"ax",%progbits
.global pn_compressed_enter
.type pn_compressed_enter,%function
pn_compressed_enter:
    push {r4-r10,lr}
    mov r10, r0
    mrs r9, cpsr
    orr r0, r9, #0xc0
    msr cpsr_c, r0
    STAGE_NOTE PN_STAGE_ENTER_MASKED
#ifdef PN_LAUNCH_CM31_SERVICE
    /* The last original power/filter/calibration state is read atomically
     * before quiesce changes any device. Failure returns on the original
     * stack with the caller's exact CPSR; no GPIO/ADC write is performed. */
    push {r1,r2}
    ldr r0, [r10,#20]
    bl pncm31_launcher_capture
    pop {r1,r2}
    cmp r0, #0
    bne .Lreturn
#endif
    /* r1 is the caller-owned diagnostic record in validated scratch memory. */
    mov r0, r1
    ldr r1, [r10,#16] /* validated handoff.model */
    bl pn_quiesce
    cmp r0, #0
    bne .Lreturn
    /* r9 is the sixth handoff field only after quiesce has succeeded. */
    ldmia r10, {r4-r9}
    /* Retire the old stack into the now-unused validation scratch BEFORE
     * touching SRAM. r9 is scratch+8192; the context is above it. Diagnostics
     * are now dead and may occupy the retired prefix in the CM service build.
     * Existing normal launches include word-aligned, non-8-byte-aligned tops.
     * Align SP down inside the retired block (at least 8188 bytes remain),
     * without changing the context source in r9. All six handoff fields are
     * already in callee-saved registers. */
.global pn_host_new_stack
.global pn_host_dram_stack
pn_host_new_stack:
pn_host_dram_stack:
    bic sp, r9, #7
    push {r0-r3,r12,lr}
    mov r0, #PN_STAGE_DRAM_STACK_READY
    add r1, sp, #24
    and r2, r9, #7
    rsb r2, r2, #8192
    bl pn_stage_note
    pop {r0-r3,r12,lr}
    mov r0, r9
    mov r1, r6
    mov r2, r7
.global pn_host_prepare_sram_call
pn_host_prepare_sram_call:
    bl pn_prepare_sram_transition
    /* Only actual cache-synchronized verification authorizes this stack. */
.global pn_host_verified_sram_stack
pn_host_verified_sram_stack:
    ldr sp, =PN_SRAM_STACK
    STAGE_NOTE PN_STAGE_SRAM_STACK_READY
    /* Make the copied code visible to instruction fetch while retaining
     * the original MMU/control state. The actual control transition lives
     * in the copied SRAM entry, never in this DRAM launcher. */
.global pn_host_copy_sync_begin
pn_host_copy_sync_begin:
1:  mrc p15,0,pc,c7,c10,3
    bne 1b
    mov r0, #0
    mcr p15,0,r0,c7,c10,4
    mcr p15,0,r0,c7,c5,0
    mov r0, r4
    mov r2, r8
    ldr r3, =PN_SRAM_STAGE
    mov r1, r5
.global pn_host_sram_branch
pn_host_sram_branch:
    bx r3
.Lreturn:
    msr cpsr_c, r9
    pop {r4-r10,pc}
.size pn_compressed_enter, .-pn_compressed_enter

/* ARM926 VIVT aliases can retain dirty bytes under an old low VA. Remove all
 * old DCache aliases while executing and stacking in disjoint DRAM. */
.section .text.pn_sram_discard_old_aliases,"ax",%progbits
.global pn_sram_discard_old_aliases
.global pn_host_alias_clean_begin
.global pn_host_alias_clean_end
.type pn_sram_discard_old_aliases,%function
pn_sram_discard_old_aliases:
pn_host_alias_clean_begin:
4:  mrc p15,0,pc,c7,c10,3
    bne 4b
    mov r0, #0
    mcr p15,0,r0,c7,c10,4
    mcr p15,0,r0,c7,c6,0
pn_host_alias_clean_end:
    bx lr
.size pn_sram_discard_old_aliases, .-pn_sram_discard_old_aliases

/* The complete, cache-line-aligned owned window is maintained before any read.
 * MVA low five bits are zero; the drain operand is separately reset to zero.
 * Old aliases were removed above and are never reused after quiesce. */
.section .text.pn_sram_flush_written_targets,"ax",%progbits
.global pn_sram_flush_written_targets
.global pn_host_mva_flush_begin
.global pn_host_mva_flush_end
.type pn_sram_flush_written_targets,%function
pn_sram_flush_written_targets:
pn_host_mva_flush_begin:
    ldr r0, =PN_SRAM_WORK_BASE
    ldr r1, =PN_SRAM_WORK_END
5:  mcr p15,0,r0,c7,c14,1
    add r0, r0, #32
    cmp r0, r1
    blo 5b
    mov r0, #0
    mcr p15,0,r0,c7,c10,4
pn_host_mva_flush_end:
    bx lr
    .ltorg
.size pn_sram_flush_written_targets, .-pn_sram_flush_written_targets
.section .note.GNU-stack,"",%progbits
