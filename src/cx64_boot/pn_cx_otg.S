/* SPDX-License-Identifier: MIT
 * First-generation USB OTG status. The two controller bases are unchanged
 * but the original CX uses OTGSC at +0x1a4 and EHCI operational registers.
 * Never power a controller up for diagnostics or touch a gated bus.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_otg_busy
pn_cx_otg_busy:
    push {r4-r6,lr}
    mrs r4, cpsr
    orr r1, r4, #0xc0
    msr cpsr_c, r1
    mov r5, #0
.Lcheck:
    mov r0, r5
    bl .Lstatus
    cmp r0, #-1
    beq .Lnext
    tst r0, #0x100
    beq .Lhost
    tst r0, #0x800
    beq .Lnext
    ldr r0, [r1, #0x1b0]
    ldr r2, [r1, #0x1b8]
    ldr r3, [r1, #0x1bc]
    orr r0, r0, r2
    orr r0, r0, r3
    ldr r2, =0x000f000f
    tst r0, r2
    bne .Lbusy
    ldr r0, [r1, #0x1ac]
    tst r0, #15
    bne .Lbusy
    b .Lnext
.Lhost:
    ldr r0, [r1, #0x184]
    tst r0, #1
    beq .Lnext
    ldr r0, [r1, #0x144]
    tst r0, #0xc000
    bne .Lbusy
.Lnext:
    adds r5, r5, #1
    cmp r5, #2
    blo .Lcheck
    mov r0, #0
    b .Lexit
.Lbusy:
    mov r0, #1
.Lexit:
    msr cpsr_c, r4
    pop {r4-r6,pc}

/* r0 in = controller index, out = actual OTGSC, or all ones if gated.
 * r1 out = live core base. Callers hold the interrupt exclusion. */
.Lstatus:
    ldr r1, =0x900b0000
    mov r3, #4
    lsl r3, r3, r0
    ldr r2, [r1, #0x20]
    orr ip, r3, r3, lsl #8
    tst r2, ip
    bne .Loff
    ldr r2, [r1, #0x18]
    tst r2, r3, lsl #3
    bne .Loff
    ldr r2, [r1, #0x28]
    tst r2, r3
    beq .Loff
    lsl r1, r0, #26
    add r1, r1, #0xb0000000
    ldr r0, [r1, #0x1a4]
    bx lr
.Loff:
    mvn r0, #0
    bx lr
.ltorg

/* Inline load replacements. Preserve every other register, including the
 * condition flags between the original conditional loads and shifts. */
.macro sample at,port,offset,back,diag
    .org \at
    push {r0-r4,r5,ip,lr}
    mrs r4, cpsr
    orr r1, r4, #0xc0
    msr cpsr_c, r1
    mov r0, #\port
    bl .Lstatus
    .if !\diag
    cmp r0, #-1
    moveq r0, #0x1100  /* ID high, session ended */
    .endif
    str r0, [sp, #\offset]
    msr cpsr_cxsf, r4
    pop {r0-r4,r5,ip,lr}
    ldr pc, =\back
    .ltorg
.endm
sample 0x100, 1, 28, 0x10321138, 1
sample 0x140, 0, 28, 0x103211e8, 1
sample 0x180, 0, 24, 0x10320fd0, 0
sample 0x1c0, 0, 0, 0x10321344, 0
/* Cradle trace arguments take ip, even when its controller is powered off.
 * Share the OTGSC sampler with event delivery. Never turn on USB for a log. */
.org 0x200
    push {r0-r4,lr}
    mrs r4,cpsr
    orr r1,r4,#0xc0
    msr cpsr_c,r1
    mov r0,#1
    bl .Lstatus
    mov ip,r0
    msr cpsr_cxsf,r4
    pop {r0-r4,pc}
.section .note.GNU-stack,"",%progbits
