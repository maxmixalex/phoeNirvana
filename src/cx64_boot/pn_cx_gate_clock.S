/* SPDX-License-Identifier: MIT
 * First-generation PMU. The CM and CX share peripheral clock 10 on
 * PMU+0x18. Handle that channel at the ordinary clock API boundary.
 * Forward all other indices to the guest PMU with its original ioctl.
 */
.syntax unified
.arm
.cpu arm926ej-s
.text
.global pn_cx_clock_query,pn_cx_clock_enable
.type pn_cx_clock_query,%function
pn_cx_clock_query:
    cmp r0,#10
    bne .Lguest_query
    ldr r1,=0x900b0018
    ldr r0,[r1]
    mov r0,r0,lsr #10
    and r0,r0,#1
    bx lr
.Lguest_query:
    ldr r3,=0x3eb
    ldr pc,=0x100024d8
.size pn_cx_clock_query,.-pn_cx_clock_query
.org 0x30
.type pn_cx_clock_enable,%function
pn_cx_clock_enable:
    cmp r0,#10
    bne .Lguest_enable
    ldr r1,=0x900b0018
    mrs r2,cpsr
    orr r3,r2,#0xc0
    msr cpsr_c,r3
    ldr r3,[r1]
    bic r3,r3,#0x400
    str r3,[r1]
    mcr p15,0,r3,c7,c10,4
    msr cpsr_c,r2
    bx lr
.Lguest_enable:
    ldr r3,=0x3ea
    ldr pc,=0x1000255c
.size pn_cx_clock_enable,.-pn_cx_clock_enable
.ltorg
/* The physical On/Home switch is not part of the keyboard matrix. The
 * legacy PMU reports the same active-low state on input bit 4. */
.org 0x90
.global pn_cx_on_level
.type pn_cx_on_level,%function
pn_cx_on_level:
    ldr r0,=0x900b0000
    ldr r0,[r0,#0x28]
    mov r0,r0,lsr #4
    and r0,r0,#1
    bx lr
.size pn_cx_on_level,.-pn_cx_on_level
.ltorg
.section .note.GNU-stack,"",%progbits
