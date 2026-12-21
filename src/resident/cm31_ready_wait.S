/* 3.1 CM controller-ready wait in the private ARM service. The 3.1 timer
 * source is a scheduler word. Its task is absent while 6.4 owns the CPU.
 * Retain the original timeout check, ready bit, final sample and failure
 * result, with an independent upper bound when the clock is not moving.
 * No write to the controller, watchdog, or timer. Same 32-byte stack.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.balign 4
.global pn_cm31_ready_wait
.type pn_cm31_ready_wait,%function
pn_cm31_ready_wait:
    push {r4,r5,fp,lr}
    add fp,sp,#12
    sub sp,sp,#16
    mov r4,#65536
    mov r0,sp
    mov r1,#5
    bl 0x10381688          /* stock timeout_start */
    ldr r5,.Linterface
.Lnext:
    mov r0,sp
    bl 0x10381724          /* stock timeout_test returns zero or one */
    cmp r0,#0
    bne .Lfinal
    ldr r1,[r5]
    ldr r0,[r1]
    tst r0,#0x20
    bne .Ldone
    subs r4,r4,#1
    bne .Lnext
.Lfinal:
    ldr r1,[r5]
    ldr r0,[r1]            /* stock final ready check at expiration */
.Ldone:
    and r0,r0,#0x20
    lsr r0,r0,#5
    add sp,sp,#16
    pop {r4,r5,fp,pc}
.size pn_cm31_ready_wait, .-pn_cm31_ready_wait
.org 132
.Linterface: .word 0x10b22d38
