/* SPDX-License-Identifier: MIT */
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
.size \name, .-\name
.endm
syscall pn_control_irqs, 14
syscall pn_fwrite, 2
syscall pn_mkdir, 15
syscall pn_rmdir, 16
syscall pn_unlink, 19
syscall pn_rename, 20
syscall pn_show_dialog, 30
/* This is a function returning the thread errno pointer, not a VAR syscall. */
syscall pn_errno_addr, 61
syscall pn_ferror, 74
.section .note.GNU-stack,"",%progbits
