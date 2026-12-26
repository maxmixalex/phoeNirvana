/* SPDX-License-Identifier: MIT
 * PL031 RTCData is a single read-only 32-bit counter. A high level interrupt
 * handler cannot acquire or release a task-owned semaphore. In that context
 * sample the counter directly. Tasks still use the entire original routine.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_rtc_read
.type pn_cx_rtc_read,%function
pn_cx_rtc_read:
    ldr ip,=pn_current_thread
    ldr ip,[ip]
    cmp ip,#0
    beq .Ltask
    ldr ip,[ip,#12]
    ldr r1,=0x48495352
    cmp ip,r1
    bne .Ltask
    ldr ip,=0x90090000
    ldr r0,[ip]
    bx lr
.Ltask:
    push {r4,lr}
    ldr pc,=0x100174cc
.ltorg
.size pn_cx_rtc_read,.-pn_cx_rtc_read
.section .note.GNU-stack,"",%progbits
