/* SPDX-License-Identifier: MIT
 * Ndless syscall-list.h. No device-specific OS entry points.
 */
.syntax unified
.cpu arm926ej-s
.arm
.text
.macro call name,id
.global \name
.type \name,%function
\name:
    push {r4,lr}
    swi \id
    pop {r4,pc}
.endm
call open_file,0
call read_file,1
call close_file,3
call stage_alloc,5
call stage_free,6
#ifndef CX_STAGE_LOADER_ONLY
call interrupts,14
call dialog,30
call hwtype,0x200002
call subtype,0x200009
call available,0x20000c
#endif
call seek_file,33
call tell_file,89
.section .note.GNU-stack,"",%progbits
