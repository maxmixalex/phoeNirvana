/* SPDX-License-Identifier: MIT
 * First-generation PL022 has a bus clock and a peripheral gate. Open
 * the bus first and close it last. Preserve the caller's interrupt mask.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.global pn_cx_ssp_open, pn_cx_ssp_close
.type pn_cx_ssp_open,%function
pn_cx_ssp_open:
    mrs r0,cpsr
    orr ip,r0,#0xc0
    msr cpsr_c,ip
    ldr r1,=0x900b0018
    ldr r2,[r1]
    bic r2,r2,#1
    str r2,[r1]
    mov r3,#0
    mcr p15,0,r3,c7,c10,4
    ldr r1,=0x900a0004
    ldr r2,[r1]
    bic r2,r2,#2048
    str r2,[r1]
    mcr p15,0,r3,c7,c10,4
    msr cpsr_c,r0
    bx lr
.size pn_cx_ssp_open,.-pn_cx_ssp_open
/* Keep both entry addresses of the paired service. The CM service
 * reserved two words between the functions for its old literal pool. */
#ifdef PN_SSP_SPLIT
.org 0x48
#else
.org 0x40
#endif
.type pn_cx_ssp_close,%function
pn_cx_ssp_close:
    mrs r0,cpsr
    orr ip,r0,#0xc0
    msr cpsr_c,ip
    ldr r1,=0x900a0004
    ldr r2,[r1]
    orr r2,r2,#2048
    str r2,[r1]
    mov r3,#0
    mcr p15,0,r3,c7,c10,4
    ldr r1,=0x900b0018
    ldr r2,[r1]
    orr r2,r2,#1
    str r2,[r1]
    mcr p15,0,r3,c7,c10,4
    msr cpsr_c,r0
    bx lr
.size pn_cx_ssp_close,.-pn_cx_ssp_close
.ltorg
.section .note.GNU-stack,"",%progbits
