/* SPDX-License-Identifier: MIT
 * Native log-pause request (command, timeout). The log driver uses timeout
 * for its lock, queue and acknowledgement. A high-level interrupt cannot
 * wait for any of them. Keep task timing and every native return status.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_log_request
.type pn_cx_log_request,%function
pn_cx_log_request:
    push {r4-r7,lr}
    ldr ip,=pn_current_thread
    ldr ip,[ip]
    cmp ip,#0
    ldrne ip,[ip,#12]
    ldr r4,=0x48495352
    cmp ip,r4
    moveq r1,#0
    ldr pc,=0x100adf74
.ltorg
.size pn_cx_log_request,.-pn_cx_log_request
.section .note.GNU-stack,"",%progbits
