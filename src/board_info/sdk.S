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
call allocate, 5
call release, 6
call error_number, 61
call hwtype, 0x200002
call ndless_rev, 0x200006
call subtype, 0x200009
call os_id, 0x20000b
call available, 0x20000c
call lcd_type, 0x20000e
.global read_manuf
.type read_manuf,%function
read_manuf:
    push {r4,lr}
    mov r2, #0
    mov r3, #0
    push {r2,r3} /* percent_max, progress_cb */
    swi 336
    add sp, sp, #8
    pop {r4,pc}
