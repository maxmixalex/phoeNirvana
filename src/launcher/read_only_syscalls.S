/* SPDX-License-Identifier: MIT
 * Only the extra public Ndless ABI entries already retained in the old
 * ordinary loader. The normal fopen/read/close/allocate stubs remain start.S.
 */
.syntax unified
.cpu arm926ej-s
.arm
.section .text.syscalls.extra,"ax",%progbits
.macro syscall name, number
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \number
    pop {r4,pc}
.size \name,.-\name
.endm
syscall pn_control_irqs,14
syscall pn_show_dialog,30
syscall pn_ferror,74
#ifdef PN_PAIRED_DECODE
syscall pn_fseek,33
#endif
.section .note.GNU-stack,"",%progbits
