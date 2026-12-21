/* SPDX-License-Identifier: MIT
 * Public Ndless file ABI. No private or write entry points. */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.syscalls.check,"ax",%progbits
.macro syscall name, number
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \number
    pop {r4,pc}
.size \name,.-\name
.endm
syscall pn_fseek,33
syscall pn_errno_addr,61
.section .note.GNU-stack,"",%progbits
