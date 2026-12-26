/* SPDX-License-Identifier: MIT
 * 6.4.0.74 Non-CAS overlay. Preserve the original flags, arguments and
 * return address, including at the guest's common error dispatch. Use
 * private scratch in the splash reservation, never the abort stack for C.
 */
#include "pn_stage_record.h"
.syntax unified
.arm
.cpu arm926ej-s
.text
.macro observe stage
    push {r0-r4, ip, lr}
    mrs r4, cpsr
    orr ip, r4, #0xc0
    msr cpsr_c, ip
    push {r4}
    mov r4, sp
    ldr sp, =0x116cdff0
    mov r1, r4              /* saved CPSR, r0-r4, ip, lr */
    mov r2, #0
    .if \stage == PN_STAGE_RUNTIME_NATIVE_ERROR
        and r3, ip, #31
        cmp r3, #0x17
        mrseq r2, spsr
    .endif
    mov r0, #\stage
    bl pn_cx_observe
    mov sp, r4
    pop {r4}
    msr cpsr_cf, r4
    pop {r0-r4, ip, lr}
.endm

/* The two hot hooks retire after their first event or the UI phase.
 * IP is the AAPCS scratch register at these function entries. */
.macro once name, stage, op, resume
.global \name
\name:
    ldr ip, 1f
    cmp ip, #0
    bne 2f
    mov ip, #1
    str ip, 1f
    observe \stage
2:  \op
    ldr pc, =\resume
1:  .word 0
.endm

.global pn_cx_start
pn_cx_start:
    observe PN_STAGE_GUEST_START
    mov r0, #0
    ldr pc, =0x10429ee0

once pn_cx_watch, PN_STAGE_GUEST_WATCH, "push {r4, lr}", 0x10337ec8
once pn_cx_io, PN_STAGE_GUEST_IO, "push {r0-r2, r4-r11, lr}", 0x11538914

.global pn_cx_mount
pn_cx_mount:
    observe PN_STAGE_GUEST_MOUNT
    /* Drawing must not consume the guest filesystem arguments. */
    push {r0-r3}
    ldr ip, =0x116c9000
    blx ip
    pop {r0-r3}
    blx r3
    observe PN_STAGE_GUEST_MOUNT_RETURN
    ldr pc, =0x116e0954

.global pn_cx_failure
pn_cx_failure:
    observe PN_STAGE_RUNTIME_FS_FAILURE
    ldr r4, =0x116e8a80
    ldr pc, =0x116e08a8

.global pn_cx_native_error
pn_cx_native_error:
    observe PN_STAGE_RUNTIME_NATIVE_ERROR
    mov ip, sp
    ldr pc, =0x103a26e8

.global pn_cx_tick
pn_cx_tick:
    push {r4-r10, lr}
    ldr r4, =0x116e8a80
    ldr r4, [r4, #4]
    ldr ip, .Lprevious
    cmp r4, ip
    bne .Lsample
    cmp r4, #1
    bne .Lresume
    /* Show a slow mount even if a reset loses Fastboot RAM. */
    ldr ip, =0x1153b5fc
    ldr ip, [ip]
    ldr r5, .Lrenewals
    cmp ip, r5
    strne ip, .Lrenewals
    bne .Lsample
    ldr ip, =0x1153b5f8
    ldr ip, [ip]
    and ip, ip, #31
    cmp ip, #1
    bne .Lresume
.Lsample:
    str r4, .Lprevious
    observe PN_STAGE_GUEST_WINDOW
.Lresume:
    ldr pc, =0x116c9004
.Lprevious:
    .word 0
.Lrenewals:
    .word 0
.ltorg
.section .note.GNU-stack,"",%progbits
