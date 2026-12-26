/* SPDX-License-Identifier: MIT
 * First-generation CX hardware I2C. Use only from the guest I2C driver.
 * Keep the original GPIO sequence, timings, transfers and status polling.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_i2c_mux
.type pn_cx_i2c_mux,%function
pn_cx_i2c_mux:
    cmp r0, #8
    ldrne pc, =0x10001fc8
    ldr r0, =0x900a0004
    mov r2, #0x00100000
    b .Lupdate
.ltorg

.org 0x20
.Lstart:
    cmp r0, #8
    ldrne pc, =0x10001fc8
    cmp r1, #0
    beq pn_cx_i2c_mux
    push {r4, lr}
    bl pn_cx_i2c_mux
    /* Only at start, immediately after IC_ENABLE was cleared. */
    ldr r1, =0x90050000
    strh r0, [r1, #0x7c]
    pop {r4, pc}
.ltorg

.org 0x60
.Lclock:
    cmp r0, #26
    ldrne pc, =0x10002558
    mov r1, #0
.Lgate:
    ldr r0, =0x900b0018
    mov r2, #0x04000000
    b .Lupdate
.ltorg

.org 0x80
.Lstop:
    push {r4, lr}
    bl 0x1000a288          /* Native 1638-tick idle wait. */
    cmp r0, #0
    mvneq r0, #49          /* Busy: -50, keep pins and clock live. */
    popeq {r4, pc}
    mov r1, #0
    ldr r0, =0x90050000
    strh r1, [r0, #0x6c]
    mov r0, #8
    bl pn_cx_i2c_mux
    mov r1, #1
    pop {r4, lr}
    b .Lgate
.ltorg

.org 0xc0
.Lfinish:
    /* r5 is the remaining count on entry. An empty FIFO alone does not
     * prove all requested bytes arrived. Preserve the native drain. */
    push {r4, lr}
    mov r4, r5
    bl 0x1000a2b0
    cmp r4, #0
    movne r0, #0
    pop {r4, pc}

.Lupdate:
    /* Protect just the shared-register read/modify/write. Restore the
     * caller's exact interrupt mask before proceeding with the transfer. */
    mrs ip, cpsr
    orr r3, ip, #0xc0
    msr cpsr_c, r3
    ldr r3, [r0]
    cmp r1, #0
    orrne r3, r3, r2
    biceq r3, r3, r2
    str r3, [r0]
    msr cpsr_c, ip
    mov r0, #0
    bx lr
.size pn_cx_i2c_mux, .-pn_cx_i2c_mux
.section .note.GNU-stack,"",%progbits
