/* SPDX-License-Identifier: MIT
 * Synchronous memory transport for the first-generation CX. No asynchronous
 * device, DMA IRQ, DDR controller or task is allocated. Keep channel state
 * in the retired callback table. Only state transitions mask IRQ/FIQ.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text,"ax",%progbits
.global pn_dma_enabled, pn_dma_busy, pn_dma_memmove, pn_dma_stop, pn_dma_init
pn_dma_enabled:
    ldr r0, =pn_dma_state
    ldr r0, [r0]
    bx lr
.org 0x0c
pn_dma_busy:
    ldr r1, =pn_dma_state
    ldr r1, [r1]
    lsr r0, r1, r0
    and r0, r0, #1
    bx lr
.ltorg
/* r0 = channel, r1 = source, r2 = destination, r3 = byte count,
 * stack arguments = completion callback and opaque user pointer. */
.org 0x54
pn_dma_memmove:
    cmp r0, #6
    mvnhs r0, #0
    bxhs lr
    push {r4-r8,lr}
    mov r4, #1
    lsl r4, r4, r0
    ldr r5, =pn_dma_state
    mrs r6, cpsr
    orr r7, r6, #0xc0
    msr cpsr_c, r7
    ldr r8, [r5]
    tst r8, r4
    orreq r8, r8, r4
    streq r8, [r5]
    msr cpsr_c, r6
    mvnne r0, #0
    popne {r4-r8,pc}
    cmp r3, #0
    beq .Ldone
    subs ip, r2, r1
    beq .Ldone
    cmp ip, r3
    blo .Lback
    orr ip, r1, r2
    tst ip, #3
    bne .Lbytes
.Lblock:
    cmp r3, #16
    blo .Lword
    ldmia r1!, {r0,r6,r7,r8}
    stmia r2!, {r0,r6,r7,r8}
    sub r3, r3, #16
    b .Lblock
.Lword:
    cmp r3, #4
    ldrhs r0, [r1], #4
    strhs r0, [r2], #4
    subhs r3, r3, #4
    bhs .Lword
    cmp r3, #0
    beq .Ldone
.Lbytes:
    ldrb r0, [r1], #1
    strb r0, [r2], #1
    subs r3, r3, #1
    bne .Lbytes
    b .Ldone
.Lback:
    add r1, r1, r3
    add r2, r2, r3
1:
    ldrb r0, [r1, #-1]!
    strb r0, [r2, #-1]!
    subs r3, r3, #1
    bne 1b
.Ldone:
    mrs r6, cpsr
    orr r7, r6, #0xc0
    msr cpsr_c, r7
    ldr r8, [r5]
    bic r8, r8, r4
    str r8, [r5]
    msr cpsr_c, r6
    ldr ip, [sp, #24]
    cmp ip, #0
    movne r0, #1
    ldrne r1, [sp, #28]
    blxne ip
    mov r0, #0
    pop {r4-r8,pc}
.ltorg
.org 0x1e0
pn_dma_stop:
    /* Nonzero pending state means a CPU copy is still active. */
    b pn_dma_enabled
.org 0x220
pn_dma_init:
    ldr r1, =pn_dma_state
    mov r0, #0
    str r0, [r1]
    bx lr
.ltorg
.section .note.GNU-stack,"",%progbits
