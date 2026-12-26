/* SPDX-License-Identifier: MIT */
.syntax unified
.arm
.cpu arm926ej-s
.text
.global pn_cx_suspend
.type pn_cx_suspend,%function
pn_cx_suspend:
    push {r4, lr}
    bl pn_cx_can_suspend
    cmp r0, #0
    pop {r4, lr}
    /* Return to the normal policy on pre-quiesce rejection. Tail-call
     * preserves the exact caller LR and TCB stack for ordinary unwind. */
    bxeq lr
    ldr pc, =0x10107358
.ltorg
.size pn_cx_suspend,.-pn_cx_suspend

/* Original 6.4 idle dispatch has checked the HISR and task queues
 * and just read its optional callback into r0. Keep that callback and
 * its BLX return intact. Sleep only in an otherwise empty dispatch.
 * IRQ/FIQ are masked over the final queue check to prevent a lost wake.
 * Interrupt sources, panel, watchdog, RTC and battery timers are live. */
.global pn_cx_idle
.type pn_cx_idle,%function
pn_cx_idle:
    cmp r0, #0
    bne .Ldispatch
    ldr r1, =0x116c1ff0
    ldr r1, [r1]
    cmp r1, #1
    bne .Ldispatch
    mrs r1, cpsr
    tst r1, #0xc0
    bne .Ldispatch
    orr r0, r1, #0xc0
    msr cpsr_c, r0
    ldr r0, [r2]
    cmp r0, #0
    ldreq r0, [r3]
    cmpeq r0, #0
    bne .Lrestore
    mcr p15, 0, r0, c7, c10, 4
.global pn_cx_idle_wfi
.type pn_cx_idle_wfi,%function
pn_cx_idle_wfi:
    mcr p15, 0, r0, c7, c0, 4
.size pn_cx_idle_wfi,.-pn_cx_idle_wfi
.Lrestore:
    mov r0, #0
    msr cpsr_c, r1
.Ldispatch:
    cmp r0, #0
    ldr pc, =0x1042afec
.ltorg
.size pn_cx_idle,.-pn_cx_idle
.section .note.GNU-stack,"",%progbits
