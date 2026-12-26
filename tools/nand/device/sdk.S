/* SPDX-License-Identifier: MIT
 * Ndless public syscall-list.h IDs. Register types from NavNet/include/navnet.h.
 * No globals or relocations. The fifth TI_NN_Read argument must stay at SP
 * across the syscall, unlike the conventional 1-4 argument veneers.
 */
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
.size \name, .-\name
.endm
call nd_malloc, 5
call nd_free, 6
call nd_interrupts, 14
call nd_dialog, 30

#ifndef PN_CM
call hwtype, 0x200002
call subtype, 0x200009
call available, 0x20000c
call nn_end, 269
call nn_next, 270
call nn_send, 273
call nn_open, 276
call nn_close, 277
call nn_first, 278
call nn_destroy, 283
call nn_create, 284
.global nn_recv
.type nn_recv,%function
nn_recv:
    push {r4,lr}
    ldr r4, [sp,#8]
    push {r4,r5}
    swi 272
    add sp, sp, #8
    pop {r4,pc}
.size nn_recv, .-nn_recv
#endif
