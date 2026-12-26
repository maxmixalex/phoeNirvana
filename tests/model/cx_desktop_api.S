/* SPDX-License-Identifier: MIT
 * Same public API slots as cx_check/stage.S, for one stock 4.5.0.1180
 * GUI snapshot without Ndless. Only this model adapter uses absolute calls.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.macro call name,id
.global \name
.type \name,%function
\name:
    ldr pc,[pc]
    nop
    .word \id
.endm
.macro returns name,id
.global \name
.type \name,%function
\name:
    mov r0,#\id
    bx lr
    nop
.endm
call open_file,0x10439660
call read_file,0x10439804
call close_file,0x10438e80
call stage_alloc,0x10433d24
call stage_free,0x10433cb0
returns interrupts,0
returns dialog,0
returns hwtype,1
returns subtype,0
returns available,1
call seek_file,0x104399f8
call tell_file,0x10439b4c
.section .note.GNU-stack,"",%progbits
