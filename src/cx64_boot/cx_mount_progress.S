/* SPDX-License-Identifier: MIT
 * First mount only. The guest IRQ window has already restored the native
 * TTBR, stack and control, checked its owner and excluded preemption.
 * No call from inside a flash wait. Keep the guest's own watchdog period.
 */
.syntax unified
.arm
.cpu arm926ej-s
.text
.balign 4
.global pn_cx_mount_progress
.type pn_cx_mount_progress,%function
pn_cx_mount_progress:
    ldr r1, =0x1153b008            /* pnsg_request.op */
    ldr r1, [r1]
    cmp r1, #5                    /* INIT */
    bne .Lresume
    mrc p15, 0, r1, c2, c0, 0
    bic r1, r1, #0x3f00
    bic r1, r1, #0xff
    ldr r2, =0xa4004000
    cmp r1, r2
    bne .Lresume
    adr r2, .Lyields
    ldr r1, [r2]
    add r3, r1, #1
    str r3, [r2]
    tst r1, #7                     /* first yield, then one in eight */
    bne .Lresume

    push {r4, lr}
    mov r4, r2
    ldr r1, [r4, #4]
    cmp r1, #4
    bhs .Ldraw
    ldr r2, =0x90060000
    ldr r3, [r2, #8]
    tst r3, #1
    beq .Ldraw
    ldr r3, [r2, #4]
    cmp r3, #0
    beq .Ldraw
    ldr ip, [r2]
    cmp r3, ip, lsr #1
    bhs .Ldraw
    ldr r3, [r2, #16]             /* never clear an expired watchdog */
    cmp r3, #0
    bne .Ldraw
    add r1, r1, #1
    str r1, [r4, #4]
    ldr ip, =0x10337ec4            /* 6.4 non-CAS watchdog poll */
    blx ip
.Ldraw:
    ldr ip, =0x116c9000            /* pnna_tick on the native display */
    blx ip
    pop {r4, lr}
.Lresume:
    ldr r0, [r4, #28]              /* displaced pnsg_window.old_if */
    bx lr
.size pn_cx_mount_progress, .-pn_cx_mount_progress
.ltorg
.org 0xf8
.Lyields:
    .word 0, 0
.section .note.GNU-stack,"",%progbits
