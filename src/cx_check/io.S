/* SPDX-License-Identifier: MIT
 * Ndless syscall-list.h. The remaining calls use the sensor tool stubs. */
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
call read_file, 1
call new_dir, 15
call rm_dir, 16
call rm_file, 19
call seek_file, 33
call flush_file, 69
call tell_file, 89
