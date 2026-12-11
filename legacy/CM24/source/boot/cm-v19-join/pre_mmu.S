/* SPDX-License-Identifier: MIT
 * One boot-only pre-MMU setup hook. Called from the original SVC-mode,
 * IRQ/FIQ-masked AF28 site; no private stack and no diagnostic ABI.
 * The original AF2C banked-stack and AF30 vector/VIC calls remain unchanged.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.pn_cx_pre_mmu,"ax",%progbits
.balign 4
.global pn_cx_pre_mmu
.type pn_cx_pre_mmu,%function
pn_cx_pre_mmu:
    str r12, pn_cx_pre_mmu_scratch_r12
    mrs r12, cpsr
    str r12, pn_cx_pre_mmu_scratch_cpsr
    orr r12, r12, #0xc0
    msr cpsr_c, r12
    ldr r12, =pn_cx_pre_mmu_frame
    stmia r12, {r0-r11}
    ldr r0, pn_cx_pre_mmu_scratch_r12
    str r0, [r12, #48]
    str sp, [r12, #52]
    str lr, [r12, #56]
    ldr r0, pn_cx_pre_mmu_scratch_cpsr
    str r0, [r12, #60]
    /* B0C0 sees the real original SVC SP. Its banked SP setup and metadata
     * stores are retained; no SPSR writes or earlier VIC accesses are added. */
    ldr r12, =0x1042b0c0
.global pn_cx_pre_mmu_native_stacks_call
pn_cx_pre_mmu_native_stacks_call:
    blx r12
    ldr r0, =0x10000000
    ldr r1, =0xa4000000
    add r2, r0, #0xa80
.global pn_cx_pre_mmu_vectors_begin
pn_cx_pre_mmu_vectors_begin:
1:  ldr r3, [r0], #4
    str r3, [r1], #4
    cmp r0, r2
    blo 1b
.global pn_cx_pre_mmu_vectors_end
pn_cx_pre_mmu_vectors_end:
    mov r0, #0
    mcr p15,0,r0,c7,c10,4
.global pn_cx_pre_mmu_restore
pn_cx_pre_mmu_restore:
    ldr r12, =pn_cx_pre_mmu_frame
    ldr r0, [r12, #60]
    msr cpsr_fsxc, r0
    ldr sp, [r12, #52]
    ldr lr, [r12, #56]
    ldmia r12, {r0-r12}
.global pn_cx_pre_mmu_native_mmu_branch
pn_cx_pre_mmu_native_mmu_branch:
    b 0x1042b1a4
.size pn_cx_pre_mmu,.-pn_cx_pre_mmu
.ltorg
.balign 4
.global pn_cx_pre_mmu_scratch_r12
pn_cx_pre_mmu_scratch_r12: .word 0
pn_cx_pre_mmu_scratch_cpsr: .word 0

.section .data.pn_cx_pre_mmu_frame,"aw",%progbits
.balign 8
.global pn_cx_pre_mmu_frame
pn_cx_pre_mmu_frame: .space 64,0
.section .note.GNU-stack,"",%progbits
