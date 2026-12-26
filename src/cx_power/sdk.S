/* SPDX-License-Identifier: MIT
 * Public Ndless syscall-list.h IDs. No host OS function addresses. */
.syntax unified
.cpu arm926ej-s
.arm
.text
.macro call name, id
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \id
    pop {r4,pc}
.endm
call open_file, 0
call write_file, 2
call close_file, 3
call error_number, 61
call hwtype, 0x200002
call subtype, 0x200009
call available, 0x20000c
call interrupts, 14
call dialog, 30
